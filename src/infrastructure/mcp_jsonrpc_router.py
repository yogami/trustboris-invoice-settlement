"""Streamable HTTP JSON-RPC 2.0 MCP router supporting Boris 2024-11-05 and 2025-06-18."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Protocol

from src.domain.enums import ExecutionPath, SettlementStatus, ValidationStatus
from src.domain.models import CallerIdentity
from src.ports.gateways import GatewayPerimeterPort

MCP_VERSION_CONNECTION_TEST = "2024-11-05"
MCP_VERSION_TOOL_PROBE = "2025-06-18"
SUPPORTED_MCP_VERSIONS = (MCP_VERSION_CONNECTION_TEST, MCP_VERSION_TOOL_PROBE)
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_ACCESS_DENIED = -32003
JSONRPC_RATE_LIMITED = -32029

INVOICE_PROPS: dict[str, object] = {
    "scenario_id": {"type": "string"},
    "raw_memo": {"type": "string"},
    "vendor_iban": {"type": "string"},
    "gross_cents": {"type": "integer"},
    "vat_rate_pct": {"type": "integer"},
    "invoice_id": {"type": "string"},
    "vendor_name": {"type": "string"},
    "llm_mode": {"type": "string"},
}

TOOL_SCHEMAS: dict[str, dict[str, object]] = {
    "parse_invoice": {
        "name": "parse_invoice",
        "description": "Parse commercial utility invoice or raw memo and screen tenant PII.",
        "inputSchema": {"type": "object", "properties": INVOICE_PROPS},
    },
    "reconcile_meters": {
        "name": "reconcile_meters",
        "description": "Verify § 2 BetrKV allocability, submeter drift, and Hamilton tenant shares.",
        "inputSchema": {"type": "object", "properties": INVOICE_PROPS},
    },
    "execute_sepa_payout": {
        "name": "execute_sepa_payout",
        "description": "Execute autonomous SEPA invoice settlement sealed with VERA Ed25519 receipts.",
        "inputSchema": {"type": "object", "properties": INVOICE_PROPS},
    },
}


class McpToolExecutorPort(Protocol):
    """Callback port executing an authorized MCP tool call."""

    async def invoke_tool(
        self,
        tool_name: str,
        arguments: dict[str, object],
        caller: CallerIdentity,
        path: ExecutionPath,
    ) -> dict[str, object]:
        """Run tool_name and return structured tool result payload."""


@dataclass(frozen=True)
class _RpcContext:
    method: str
    req_id: object
    params: dict[str, object]
    credential: str
    path: ExecutionPath


def _jsonrpc_ok(req_id: object, result: dict[str, object]) -> dict[str, object]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_err(req_id: object, code: int, message: str) -> dict[str, object]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _negotiate_protocol_version(params: dict[str, object]) -> str:
    requested = str(params.get("protocolVersion", ""))
    return requested if requested in SUPPORTED_MCP_VERSIONS else MCP_VERSION_TOOL_PROBE


def _build_initialize_result(params: dict[str, object]) -> dict[str, object]:
    return {
        "protocolVersion": _negotiate_protocol_version(params),
        "capabilities": {"tools": {"listChanged": False}},
        "serverInfo": {"name": "trustboris-invoice-settlement", "version": "0.1.0"},
    }


def _block_error_code(status: SettlementStatus) -> int:
    return JSONRPC_RATE_LIMITED if status == SettlementStatus.BLOCKED_THROTTLE else JSONRPC_ACCESS_DENIED


class McpJsonRpcRouter:
    """Dispatches Streamable HTTP MCP JSON-RPC 2.0 calls with Boris perimeter checks."""

    def __init__(self, perimeter: GatewayPerimeterPort, executor: McpToolExecutorPort) -> None:
        self._perimeter = perimeter
        self._executor = executor

    def _extract_params(self, payload: dict[str, object]) -> dict[str, object]:
        raw_params = payload.get("params")
        return raw_params if isinstance(raw_params, dict) else {}

    async def handle_message(
        self,
        payload: dict[str, object],
        credential: str,
        path: ExecutionPath,
    ) -> dict[str, object] | None:
        """Handle one JSON-RPC 2.0 MCP message; return None for notifications."""
        method = str(payload.get("method", ""))
        req_id = payload.get("id")
        if method == "notifications/initialized" or req_id is None:
            return None
        ctx = _RpcContext(
            method=method,
            req_id=req_id,
            params=self._extract_params(payload),
            credential=credential,
            path=path,
        )
        return await self._dispatch_request(ctx)

    async def _dispatch_request(self, ctx: _RpcContext) -> dict[str, object]:
        if ctx.method in {"initialize", "ping"}:
            result = _build_initialize_result(ctx.params) if ctx.method == "initialize" else {}
            return _jsonrpc_ok(ctx.req_id, result)
        caller = self._perimeter.authenticate(ctx.credential, ctx.path)
        return await self._dispatch_authed(ctx, caller)

    def _non_call_response(self, ctx: _RpcContext, caller: CallerIdentity) -> dict[str, object]:
        if ctx.method == "tools/list":
            tools = [TOOL_SCHEMAS[name] for name in self._perimeter.visible_tools(caller, ctx.path)]
            return _jsonrpc_ok(ctx.req_id, {"tools": tools})
        return _jsonrpc_err(ctx.req_id, JSONRPC_METHOD_NOT_FOUND, f"Unsupported MCP method: {ctx.method}")

    async def _dispatch_authed(self, ctx: _RpcContext, caller: CallerIdentity) -> dict[str, object]:
        if ctx.method == "tools/call":
            return await self._handle_tool_call(ctx, caller)
        return self._non_call_response(ctx, caller)

    async def _handle_tool_call(self, ctx: _RpcContext, caller: CallerIdentity) -> dict[str, object]:
        tool_name = str(ctx.params.get("name", ""))
        if tool_name not in TOOL_SCHEMAS:
            return _jsonrpc_err(ctx.req_id, JSONRPC_INVALID_PARAMS, f"Unknown MCP tool: {tool_name}")
        return await self._execute_checked_tool(ctx, caller, tool_name)

    async def _execute_checked_tool(
        self,
        ctx: _RpcContext,
        caller: CallerIdentity,
        tool_name: str,
    ) -> dict[str, object]:
        decision = self._perimeter.authorize_and_record(caller, tool_name, ctx.path)
        if decision.allowed != ValidationStatus.VALID:
            return _jsonrpc_err(
                ctx.req_id,
                _block_error_code(decision.blocked_status),
                f"Blocked by {decision.blocked_status.value}",
            )
        raw_args = ctx.params.get("arguments")
        args: dict[str, object] = raw_args if isinstance(raw_args, dict) else {}
        result = await self._executor.invoke_tool(tool_name, args, caller, ctx.path)
        return _jsonrpc_ok(ctx.req_id, {"content": [{"type": "text", "text": json.dumps(result)}]})
