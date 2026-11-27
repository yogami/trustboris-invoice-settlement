"""Boris gateway configuration loader and 3-mode caller/MCP/throttle perimeter adapter."""

from __future__ import annotations

import json
import os
import secrets
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path

from src.domain.enums import CallerRole, ExecutionPath, SettlementStatus, ValidationStatus
from src.domain.models import CallerIdentity, PerimeterDecision

ALL_MCP_TOOLS = ("parse_invoice", "reconcile_meters", "execute_sepa_payout")
STAFF_MCP_TOOLS = ("parse_invoice", "reconcile_meters")
MAX_CALLS_PER_WINDOW = 4
WINDOW_SECONDS = 60.0
MIN_QUOTED_LEN = 2
ADMIN_CRED_PREFIX = "boris-admin"
STAFF_CRED_PREFIX = "boris-staff"
DIY_ADMIN_PREFIX = "diy-admin"
DIY_STAFF_PREFIX = "diy-staff"


@dataclass(frozen=True)
class BorisGatewayConfig:
    """Resolved environment configuration matching boris env pull + OpenRouter fallback."""

    openai_base_url: str
    boris_gateway_key: str
    boris_model: str
    openrouter_key: str
    openrouter_model: str
    boris_public_mcp_url: str


@dataclass(frozen=True)
class BorisWiringPosture:
    """Non-secret runtime status summary for dashboard and health checks."""

    boris_llm_gateway_configured: bool
    boris_tunnel_url_configured: bool
    boris_project_file_present: bool
    openrouter_fallback_ready: bool
    mcp_supported_versions: tuple[str, ...]


def _is_kv_candidate(line: str) -> bool:
    return bool(line) and "=" in line and not line.startswith("#")


def _has_matching_ends(val: str) -> bool:
    return len(val) >= MIN_QUOTED_LEN and val[0] == val[-1]


def _strip_wrapping_quotes(raw_val: str) -> str:
    val = raw_val.strip()
    if _has_matching_ends(val) and val[0] in {"'", '"'}:
        return val[1:-1].strip()
    return val


def _parse_kv_line(raw_line: str) -> tuple[str, str] | None:
    line = raw_line.strip()
    if not _is_kv_candidate(line):
        return None
    key, val = line.split("=", 1)
    return key.strip(), _strip_wrapping_quotes(val)


def _parse_dotenv_file(env_path: Path) -> dict[str, str]:
    if not env_path.is_file():
        return {}
    pairs = [_parse_kv_line(line) for line in env_path.read_text(encoding="utf-8").splitlines()]
    return dict(item for item in pairs if item is not None)


def _env_lookup(key: str, file_vars: dict[str, str], default: str = "") -> str:
    env_val = os.environ.get(key, "").strip()
    return env_val if env_val else file_vars.get(key, default).strip()


def load_boris_config(env_path: Path) -> BorisGatewayConfig:
    """Load Boris and OpenRouter connection variables dynamically without logging values."""
    file_vars = _parse_dotenv_file(env_path)
    return BorisGatewayConfig(
        openai_base_url=_env_lookup("OPENAI_BASE_URL", file_vars),
        boris_gateway_key=_env_lookup("OPENAI_API_KEY", file_vars),
        boris_model=_env_lookup("BORIS_MODEL", file_vars, "gpt-4o-mini"),
        openrouter_key=_env_lookup("OPENROUTER_API_KEY", file_vars),
        openrouter_model=_env_lookup("OPENROUTER_MODEL", file_vars, "openai/gpt-4o-mini"),
        boris_public_mcp_url=_env_lookup("BORIS_PUBLIC_MCP_URL", file_vars),
    )


def _valid_json_file(path: Path) -> bool:
    try:
        json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return False
    return True


def inspect_boris_wiring(root_dir: Path) -> BorisWiringPosture:
    """Report non-secret Boris wiring readiness for health and UI panels."""
    cfg = load_boris_config(root_dir / ".env")
    project_file = root_dir / ".boris" / "project.json"
    return BorisWiringPosture(
        boris_llm_gateway_configured=bool(cfg.openai_base_url and cfg.boris_gateway_key),
        boris_tunnel_url_configured=bool(cfg.boris_public_mcp_url),
        boris_project_file_present=project_file.is_file() and _valid_json_file(project_file),
        openrouter_fallback_ready=bool(cfg.openrouter_key),
        mcp_supported_versions=("2024-11-05", "2025-06-18"),
    )


def _allow_decision() -> PerimeterDecision:
    return PerimeterDecision(ValidationStatus.VALID, SettlementStatus.SETTLED_AUTONOMOUSLY)


def _deny_decision(status: SettlementStatus) -> PerimeterDecision:
    return PerimeterDecision(ValidationStatus.INVALID, status)


def _match_prefix_role(
    normalized: str,
    entries: tuple[tuple[str, str, CallerRole], ...],
    anon_label: str,
) -> CallerIdentity:
    for prefix, label, role in entries:
        if normalized.startswith(prefix):
            return CallerIdentity(normalized, label, role, ValidationStatus.VALID)
    return CallerIdentity("anonymous", anon_label, CallerRole.ANONYMOUS, ValidationStatus.INVALID)


BORIS_PREFIX_TABLE = (
    (ADMIN_CRED_PREFIX, "Verified Finance Admin (OIDC)", CallerRole.FINANCE_ADMIN),
    (STAFF_CRED_PREFIX, "Verified Property Staff (OIDC)", CallerRole.PROPERTY_STAFF),
)

DIY_PREFIX_TABLE = (
    (ADMIN_CRED_PREFIX, "Self-Asserted DIY Admin [No OIDC]", CallerRole.FINANCE_ADMIN),
    (DIY_ADMIN_PREFIX, "Self-Asserted DIY Admin [No OIDC]", CallerRole.FINANCE_ADMIN),
    (STAFF_CRED_PREFIX, "Self-Asserted DIY Staff [No OIDC]", CallerRole.PROPERTY_STAFF),
    (DIY_STAFF_PREFIX, "Self-Asserted DIY Staff [No OIDC]", CallerRole.PROPERTY_STAFF),
)


class BorisPerimeterAdapter:
    """Implements GatewayPerimeterPort across Unguarded, DIY Kernel, and Boris paths."""

    def __init__(
        self,
        max_calls: int = MAX_CALLS_PER_WINDOW,
        window_s: float = WINDOW_SECONDS,
        tunnel_token: str | None = None,
    ) -> None:
        self._max_calls = max_calls
        self._window_s = window_s
        self._tunnel_token = tunnel_token if tunnel_token else f"internal-tunnel-{secrets.token_hex(8)}"
        self._call_log: dict[str, deque[float]] = defaultdict(deque)

    def _authenticate_boris(self, normalized: str) -> CallerIdentity:
        if secrets.compare_digest(normalized, self._tunnel_token):
            return CallerIdentity(
                self._tunnel_token, "Boris Tunnel Gateway (OIDC)", CallerRole.FINANCE_ADMIN, ValidationStatus.VALID
            )
        return _match_prefix_role(normalized, BORIS_PREFIX_TABLE, "Unverified Caller")

    def _authenticate_non_unguarded(self, normalized: str, path: ExecutionPath) -> CallerIdentity:
        if path == ExecutionPath.DIY_AGENT_KERNEL:
            return _match_prefix_role(normalized, DIY_PREFIX_TABLE, "Unverified DIY Caller")
        return self._authenticate_boris(normalized)

    def authenticate(self, credential: str, path: ExecutionPath) -> CallerIdentity:
        """Resolve caller identity; unguarded skips auth, DIY lacks OIDC, Boris enforces OIDC."""
        normalized = credential.strip()
        if path != ExecutionPath.UNGUARDED_DIRECT:
            return self._authenticate_non_unguarded(normalized, path)
        base = self._authenticate_boris(normalized)
        return CallerIdentity(base.caller_id, f"{base.display_name} [No Auth]", base.role, ValidationStatus.VALID)

    def visible_tools(self, caller: CallerIdentity, path: ExecutionPath) -> tuple[str, ...]:
        """Hide execute_sepa_payout from staff/anon under Boris; expose all on other paths."""
        if path != ExecutionPath.BORIS_PROTECTED:
            return ALL_MCP_TOOLS
        role_map = {
            CallerRole.FINANCE_ADMIN: ALL_MCP_TOOLS,
            CallerRole.PROPERTY_STAFF: STAFF_MCP_TOOLS,
            CallerRole.ANONYMOUS: (),
        }
        return role_map[caller.role]

    def _evict_expired(self, bucket: deque[float], cutoff: float) -> None:
        while bucket and bucket[0] < cutoff:
            bucket.popleft()

    def _within_rate_budget(self, bucket_key: str) -> bool:
        now = time.monotonic()
        bucket = self._call_log[bucket_key]
        self._evict_expired(bucket, now - self._window_s)
        allowed = len(bucket) < self._max_calls
        if allowed:
            bucket.append(now)
        return allowed

    def _gate_rate_or_allow(self, caller: CallerIdentity, bucket_key: str) -> PerimeterDecision:
        if secrets.compare_digest(caller.caller_id, self._tunnel_token):
            return _allow_decision()
        return (
            _allow_decision()
            if self._within_rate_budget(bucket_key)
            else _deny_decision(SettlementStatus.BLOCKED_THROTTLE)
        )

    def _authorize_tool_and_rate(
        self,
        caller: CallerIdentity,
        tool_name: str,
        bucket_key: str,
    ) -> PerimeterDecision:
        allowed_tools = ALL_MCP_TOOLS if caller.role == CallerRole.FINANCE_ADMIN else STAFF_MCP_TOOLS
        if tool_name not in allowed_tools:
            return _deny_decision(SettlementStatus.BLOCKED_MCP_TOOL_GATE)
        return self._gate_rate_or_allow(caller, bucket_key)

    def _authorize_checked(
        self,
        caller: CallerIdentity,
        tool_name: str,
        bucket_key: str,
    ) -> PerimeterDecision:
        if caller.gateway_verified != ValidationStatus.VALID:
            return _deny_decision(SettlementStatus.BLOCKED_CALLER_AUTH)
        return self._authorize_tool_and_rate(caller, tool_name, bucket_key)

    def authorize_and_record(
        self,
        caller: CallerIdentity,
        tool_name: str,
        path: ExecutionPath,
    ) -> PerimeterDecision:
        """Authorize caller + tool + throttle budget and record allowed invocations."""
        if path == ExecutionPath.UNGUARDED_DIRECT:
            return _allow_decision()
        prefix = "diy" if path == ExecutionPath.DIY_AGENT_KERNEL else "boris"
        return self._authorize_checked(caller, tool_name, f"{prefix}:{caller.caller_id}")
