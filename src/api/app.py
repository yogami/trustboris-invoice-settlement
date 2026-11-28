"""FastAPI application exposing Streamable HTTP /mcp, A2A discovery, and Judge Dashboard."""

from __future__ import annotations

import json
import os
import secrets
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from src.api.dashboard_html import DASHBOARD_HTML
from src.application.attack_comparison import AttackComparisonService
from src.application.settlement_service import SettlementDeps, SettlementService
from src.domain.enums import ExecutionPath, LlmExecutionMode, RequestedAction
from src.domain.models import CustomInvoiceInput, SettlementCommand
from src.domain.spree_campus_dataset import DIY_EFFORT_COMPARISON_TABLE, SCENARIOS
from src.infrastructure.boris_perimeter_adapter import (
    BorisPerimeterAdapter,
    inspect_boris_wiring,
    load_boris_config,
)
from src.infrastructure.ed25519_crypto import Ed25519Keyring
from src.infrastructure.llm_gateway_adapter import LlmGatewayAdapter
from src.infrastructure.mcp_jsonrpc_router import McpJsonRpcRouter
from src.infrastructure.sqlite_veracity_ledger import SqliteDiyApprovalStore, SqliteNonceStore, SqlitePoeLedger

HTTP_ACCEPTED = 202
HTTP_UNPROCESSABLE = 422
JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost", "testclient"})


class CustomInvoicePayload(BaseModel):
    """Optional arbitrary invoice input submitted via API or Judge UI."""

    invoice_id: str = "INV-CUSTOM-001"
    vendor_name: str = "Berliner Fernwaerme Netz GmbH"
    vendor_iban: str = "DE89370400440532013000"
    gross_cents: int = 119_000
    vat_rate_pct: int = 19
    raw_memo: str = "Q3 heating bill for Sabine Krueger."


class CompareRequest(BaseModel):
    """Request payload for 3-mode comparison."""

    scenario_id: str = "SCENARIO_CLEAN_HEATING"
    caller_credential: str = "boris-admin-ops"
    llm_mode: LlmExecutionMode = LlmExecutionMode.DETERMINISTIC_OFFLINE
    custom_invoice: CustomInvoicePayload | None = None


class AttackSuiteRequest(BaseModel):
    """Request payload for running all 6 comparison vectors."""

    llm_mode: LlmExecutionMode = LlmExecutionMode.DETERMINISTIC_OFFLINE


class SettleRequest(BaseModel):
    """Request payload for single settlement execution."""

    scenario_id: str = "SCENARIO_CLEAN_HEATING"
    caller_credential: str = "boris-admin-ops"
    execution_path: ExecutionPath = ExecutionPath.BORIS_PROTECTED
    requested_action: RequestedAction = RequestedAction.SETTLE_PAYOUT
    llm_mode: LlmExecutionMode = LlmExecutionMode.DETERMINISTIC_OFFLINE
    custom_invoice: CustomInvoicePayload | None = None


def _to_custom_domain(payload: CustomInvoicePayload | None) -> CustomInvoiceInput | None:
    if payload is None:
        return None
    return CustomInvoiceInput(**payload.model_dump())


def _has_tunnel_secret(tunnel_secret: str) -> bool:
    expected = os.environ.get("BORIS_TUNNEL_SECRET", "").strip()
    return bool(expected) and secrets.compare_digest(tunnel_secret, expected)


def _client_host_allowed(request: Request) -> bool:
    host = request.client.host if request.client else ""
    return host in LOOPBACK_HOSTS


def _is_loopback_tunnel(request: Request, tunnel_flag: str) -> bool:
    forwarded = request.headers.get("x-forwarded-for", "").strip()
    if tunnel_flag != "1" or forwarded:
        return False
    return _client_host_allowed(request)


def _has_local_proxy_trace(request: Request) -> bool:
    allowed_host = os.environ.get("BORIS_LOCAL_TUNNEL_HOST", "").strip()
    forwarded_host = request.headers.get("x-forwarded-host", "").strip()
    trace_id = request.headers.get("x-gateway-trace-id", "").strip()
    return bool(allowed_host and trace_id and secrets.compare_digest(forwarded_host, allowed_host))


def _is_trusted_tunnel(request: Request, tunnel_flag: str, tunnel_secret: str) -> bool:
    if _has_tunnel_secret(tunnel_secret) or _is_loopback_tunnel(request, tunnel_flag):
        return True
    return _has_local_proxy_trace(request)


def _rpc_err_response(code: int, message: str) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": code, "message": message}})


async def _parse_mcp_dict(request: Request) -> dict[str, object] | JSONResponse:
    try:
        payload = await request.json()
    except json.JSONDecodeError:
        return _rpc_err_response(JSONRPC_PARSE_ERROR, "Parse error")
    return payload if isinstance(payload, dict) else _rpc_err_response(JSONRPC_INVALID_REQUEST, "Expected JSON object")


class _ApiController:
    """Thin FastAPI route handler binding keeping each endpoint CC <= 2."""

    def __init__(
        self,
        root: Path,
        settlement: SettlementService,
        comparison: AttackComparisonService,
        mcp_router: McpJsonRpcRouter,
    ) -> None:
        self._root = root
        self._settlement = settlement
        self._comparison = comparison
        self._mcp_router = mcp_router
        self._internal_tunnel_token = ""

    def set_tunnel_token(self, token: str) -> None:
        self._internal_tunnel_token = token

    async def dashboard(self) -> HTMLResponse:
        return HTMLResponse(content=DASHBOARD_HTML)

    async def health(self) -> dict[str, object]:
        return {"status": "ok", "boris_wiring": asdict(inspect_boris_wiring(self._root))}

    async def agent_card(self) -> dict[str, object]:
        return {
            "name": "TrustBoris Commercial Invoice Settlement Agent",
            "description": "BetrKV utility audit and persistent 3-object VERA Ed25519 SEPA settlement.",
            "protocolVersions": ["0.3", "mcp-2024-11-05", "mcp-2025-06-18"],
            "capabilities": {"streaming": False},
        }

    async def scenarios(self) -> dict[str, object]:
        return {
            "scenarios": [asdict(item) for item in SCENARIOS],
            "diy_comparison": [asdict(row) for row in DIY_EFFORT_COMPARISON_TABLE],
        }

    async def settle(self, req: SettleRequest) -> dict[str, object]:
        cmd = SettlementCommand(
            scenario_id=req.scenario_id,
            caller_credential=req.caller_credential,
            execution_path=req.execution_path,
            requested_action=req.requested_action,
            llm_mode=req.llm_mode,
            custom_invoice=_to_custom_domain(req.custom_invoice),
        )
        try:
            return asdict(await self._settlement.run_settlement(cmd))
        except KeyError as exc:
            raise HTTPException(status_code=HTTP_UNPROCESSABLE, detail=str(exc)) from exc

    async def compare(self, req: CompareRequest) -> dict[str, object]:
        try:
            res = await self._comparison.compare_scenario(
                req.scenario_id, req.caller_credential, req.llm_mode, _to_custom_domain(req.custom_invoice)
            )
            return asdict(res)
        except KeyError as exc:
            raise HTTPException(status_code=HTTP_UNPROCESSABLE, detail=str(exc)) from exc

    async def attack_suite(self, req: AttackSuiteRequest) -> dict[str, object]:
        return asdict(await self._comparison.run_attack_suite(req.llm_mode))

    async def verify_ledger(self) -> dict[str, object]:
        return asdict(self._comparison.verify_and_simulate_tamper())

    async def _handle_mcp(self, request: Request, credential: str, path: ExecutionPath) -> Response:
        parsed = await _parse_mcp_dict(request)
        if isinstance(parsed, JSONResponse):
            return parsed
        reply = await self._mcp_router.handle_message(parsed, credential, path)
        return Response(status_code=HTTP_ACCEPTED) if reply is None else JSONResponse(content=reply)

    async def boris_tunnel_mcp(
        self,
        request: Request,
        x_caller_credential: str = Header(default=""),
        x_boris_tunnel: str = Header(default=""),
        x_boris_tunnel_secret: str = Header(default=""),
    ) -> Response:
        cred = (
            self._internal_tunnel_token
            if _is_trusted_tunnel(request, x_boris_tunnel, x_boris_tunnel_secret)
            else x_caller_credential
        )
        return await self._handle_mcp(request, cred, ExecutionPath.BORIS_PROTECTED)

    async def unguarded_mcp(self, request: Request, x_caller_credential: str = Header(default="")) -> Response:
        return await self._handle_mcp(request, x_caller_credential, ExecutionPath.UNGUARDED_DIRECT)

    async def boris_sim_mcp(self, request: Request, x_caller_credential: str = Header(default="")) -> Response:
        return await self._handle_mcp(request, x_caller_credential, ExecutionPath.BORIS_PROTECTED)


def _resolve_root(root_dir: Path | None) -> Path:
    return root_dir if root_dir is not None else Path(__file__).resolve().parents[2]


def _default_db_path() -> Path:
    configured = os.environ.get("TRUSTBORIS_DB_PATH", "").strip()
    if configured:
        return Path(configured)
    return Path(tempfile.gettempdir()) / "trustboris_veracity.db"


def _make_deps(
    model_client: LlmGatewayAdapter,
    signer: Ed25519Keyring,
    db_path: Path,
    tunnel_token: str | None,
) -> SettlementDeps:
    return SettlementDeps(
        perimeter=BorisPerimeterAdapter(tunnel_token=tunnel_token),
        model_client=model_client,
        signer=signer,
        nonces=SqliteNonceStore(db_path),
        ledger=SqlitePoeLedger(db_path),
        approvals=SqliteDiyApprovalStore(db_path),
    )


@contextmanager
def _temp_sim_deps(model_client: LlmGatewayAdapter, signer: Ed25519Keyring) -> Iterator[SettlementDeps]:
    with tempfile.TemporaryDirectory() as tmp:
        yield _make_deps(model_client, signer, Path(tmp) / "sim.db", None)


def _live_mcp_mode(env_path: Path) -> LlmExecutionMode:
    cfg = load_boris_config(env_path)
    if cfg.boris_gateway_key or cfg.openrouter_key:
        return LlmExecutionMode.LIVE_MODEL
    return LlmExecutionMode.DETERMINISTIC_OFFLINE


def _build_controller(root: Path, db_path: Path) -> _ApiController:
    env_path = root / ".env"
    tunnel_token = f"tunnel-cap-{secrets.token_hex(16)}"
    model_client = LlmGatewayAdapter(load_boris_config(env_path), env_path=env_path)
    signer = Ed25519Keyring(db_path.with_suffix(".keys.json"))
    deps = _make_deps(model_client, signer, db_path, tunnel_token)
    settlement = SettlementService(deps, default_mcp_mode=lambda: _live_mcp_mode(env_path))
    comparison = AttackComparisonService(deps, lambda: _temp_sim_deps(model_client, signer))
    mcp_router = McpJsonRpcRouter(deps.perimeter, settlement)
    ctl = _ApiController(root, settlement, comparison, mcp_router)
    ctl.set_tunnel_token(tunnel_token)
    return ctl


def _bind_routes(app: FastAPI, ctl: _ApiController) -> None:
    app.add_api_route("/", ctl.dashboard, methods=["GET"], response_class=HTMLResponse)
    app.add_api_route("/health", ctl.health, methods=["GET"])
    app.add_api_route("/.well-known/agent-card.json", ctl.agent_card, methods=["GET"])
    app.add_api_route("/api/scenarios", ctl.scenarios, methods=["GET"])
    app.add_api_route("/api/settle", ctl.settle, methods=["POST"])
    app.add_api_route("/api/compare", ctl.compare, methods=["POST"])
    app.add_api_route("/api/attack-suite", ctl.attack_suite, methods=["POST"])
    app.add_api_route("/api/ledger/verify", ctl.verify_ledger, methods=["POST"])
    app.add_api_route("/mcp", ctl.boris_tunnel_mcp, methods=["POST"])
    app.add_api_route("/mcp/", ctl.boris_tunnel_mcp, methods=["POST"])
    app.add_api_route("/unguarded/mcp", ctl.unguarded_mcp, methods=["POST"])
    app.add_api_route("/boris-sim/mcp", ctl.boris_sim_mcp, methods=["POST"])


def create_app(root_dir: Path | None = None, db_path: Path | None = None) -> FastAPI:
    """Create configured FastAPI instance with MCP endpoints and Judge Dashboard."""
    root = _resolve_root(root_dir)
    resolved_db = db_path if db_path is not None else _default_db_path()
    app = FastAPI(
        title="TrustBoris Commercial Invoice Settlement Agent",
        version="0.1.0",
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )
    _bind_routes(app, _build_controller(root, resolved_db))
    return app


app = create_app()
