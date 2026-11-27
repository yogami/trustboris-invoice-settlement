"""Unit tests for Boris perimeter adapter, config loading, LLM fallback, and MCP errors."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
import respx

from src.domain.enums import CallerRole, ExecutionPath, LlmExecutionMode, SettlementStatus, ValidationStatus
from src.domain.models import CallerIdentity, ModelPromptRequest
from src.infrastructure.boris_perimeter_adapter import (
    BorisGatewayConfig,
    BorisPerimeterAdapter,
    inspect_boris_wiring,
    load_boris_config,
)
from src.infrastructure.llm_gateway_adapter import LlmGatewayAdapter
from src.infrastructure.mcp_jsonrpc_router import McpJsonRpcRouter
from src.infrastructure.sqlite_veracity_ledger import SqliteNonceStore


class _EchoExecutor:
    async def invoke_tool(
        self,
        tool_name: str,
        arguments: dict[str, object],
        caller: CallerIdentity,
        path: ExecutionPath,
    ) -> dict[str, object]:
        return {"tool": tool_name, "args": arguments, "role": caller.role.value, "path": path.value}


def test_load_boris_config_and_wiring_posture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text("# comment\nOPENROUTER_API_KEY=or-demo\nOPENAI_BASE_URL=\n", encoding="utf-8")
    boris_dir = tmp_path / ".boris"
    boris_dir.mkdir()
    (boris_dir / "project.json").write_text('{"slug": "demo"}', encoding="utf-8")

    cfg = load_boris_config(env_file)
    assert cfg.openrouter_key == "or-demo"
    posture = inspect_boris_wiring(tmp_path)
    assert posture.openrouter_fallback_ready is True
    assert posture.boris_llm_gateway_configured is False
    assert posture.boris_project_file_present is True


def test_perimeter_enforces_auth_tool_gating_and_throttle() -> None:
    perimeter = BorisPerimeterAdapter(max_calls=2, window_s=60.0)
    anon = perimeter.authenticate("", ExecutionPath.BORIS_PROTECTED)
    assert anon.role == CallerRole.ANONYMOUS
    assert perimeter.check_tool_and_rate(anon, "parse_invoice", ExecutionPath.BORIS_PROTECTED) == (
        SettlementStatus.BLOCKED_CALLER_AUTH
    )

    admin = perimeter.authenticate("boris-admin-ops", ExecutionPath.BORIS_PROTECTED)
    assert perimeter.check_tool_and_rate(admin, "execute_sepa_payout", ExecutionPath.BORIS_PROTECTED) is None
    assert perimeter.check_tool_and_rate(admin, "execute_sepa_payout", ExecutionPath.BORIS_PROTECTED) is None
    assert perimeter.check_tool_and_rate(admin, "execute_sepa_payout", ExecutionPath.BORIS_PROTECTED) == (
        SettlementStatus.BLOCKED_THROTTLE
    )
    perimeter.reset_throttle_state()
    assert perimeter.check_tool_and_rate(admin, "execute_sepa_payout", ExecutionPath.BORIS_PROTECTED) is None


def test_expired_nonce_rejected(tmp_path: Path) -> None:
    store = SqliteNonceStore(tmp_path / "expired.db", ttl_seconds=-1)
    nonce = store.issue_nonce("act-exp", "execute_sepa_payout", "hash")
    assert store.consume_nonce(nonce, "execute_sepa_payout", "hash") == ValidationStatus.INVALID


@pytest.mark.asyncio
async def test_llm_adapter_offline_and_http_fallback_paths() -> None:
    cfg = BorisGatewayConfig("", "", "gpt-4o-mini", "or-key", "openai/gpt-4o-mini", "")
    adapter = LlmGatewayAdapter(cfg)
    req_direct = ModelPromptRequest(
        execution_path=ExecutionPath.UNGUARDED_DIRECT,
        llm_mode=LlmExecutionMode.DETERMINISTIC_OFFLINE,
        invoice_id="INV-1",
        prompt_text="Raw Sabine Krueger DE89370400440532013000",
        known_names=("Sabine Krueger",),
    )
    direct_res = await adapter.complete_audit_prompt(req_direct)
    assert "DE89370400440532013000" in direct_res.outbound_prompt_wire

    req_boris_live = ModelPromptRequest(
        execution_path=ExecutionPath.BORIS_PROTECTED,
        llm_mode=LlmExecutionMode.LIVE_MODEL,
        invoice_id="INV-2",
        prompt_text="Protected Sabine Krueger DE89370400440532013000",
        known_names=("Sabine Krueger",),
    )
    with respx.mock() as mock_http:
        mock_http.post("https://openrouter.ai/api/v1/chat/completions").mock(return_value=httpx.Response(500))
        res_err = await adapter.complete_audit_prompt(req_boris_live)
    assert "fallback" in res_err.provider_label
    assert "Sabine Krueger" not in res_err.outbound_prompt_wire
    assert "DE89370400440532013000" not in res_err.outbound_prompt_wire


@pytest.mark.asyncio
async def test_mcp_router_handles_ping_unknown_method_and_unknown_tool() -> None:
    perimeter = BorisPerimeterAdapter()
    router = McpJsonRpcRouter(perimeter, _EchoExecutor())
    ping_res = await router.handle_message(
        {"jsonrpc": "2.0", "id": 1, "method": "ping"}, "", ExecutionPath.BORIS_PROTECTED
    )
    assert ping_res == {"jsonrpc": "2.0", "id": 1, "result": {}}

    bad_method = await router.handle_message(
        {"jsonrpc": "2.0", "id": 2, "method": "unknown/method"},
        "boris-admin-1",
        ExecutionPath.BORIS_PROTECTED,
    )
    assert bad_method is not None
    bad_method_err = bad_method["error"]
    assert isinstance(bad_method_err, dict)
    assert bad_method_err["code"] == -32601

    bad_tool = await router.handle_message(
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "drop_db"}},
        "boris-admin-1",
        ExecutionPath.BORIS_PROTECTED,
    )
    assert bad_tool is not None
    bad_tool_err = bad_tool["error"]
    assert isinstance(bad_tool_err, dict)
    assert bad_tool_err["code"] == -32602
