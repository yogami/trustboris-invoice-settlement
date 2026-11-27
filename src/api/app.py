"""FastAPI application exposing Streamable HTTP /mcp, A2A discovery, and Judge Dashboard."""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

from fastapi import FastAPI, Header, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from src.api.dashboard_html import DASHBOARD_HTML
from src.application.attack_comparison import AttackComparisonService
from src.application.settlement_service import SettlementDeps, SettlementService
from src.domain.enums import ExecutionPath, LlmExecutionMode, RequestedAction
from src.domain.models import SettlementCommand
from src.domain.spree_campus_dataset import DIY_EFFORT_COMPARISON_TABLE, SCENARIOS
from src.infrastructure.boris_perimeter_adapter import (
    BorisPerimeterAdapter,
    inspect_boris_wiring,
    load_boris_config,
)
from src.infrastructure.ed25519_crypto import Ed25519Keyring
from src.infrastructure.llm_gateway_adapter import LlmGatewayAdapter
from src.infrastructure.mcp_jsonrpc_router import McpJsonRpcRouter
from src.infrastructure.sqlite_veracity_ledger import SqliteNonceStore, SqlitePoeLedger

HTTP_ACCEPTED = 202
DEFAULT_DB_FILENAME = "veracity_ledger.db"


class CompareRequest(BaseModel):
    """Request payload for side-by-side comparison."""

    scenario_id: str = "SCENARIO_CLEAN_HEATING"
    caller_credential: str = "boris-admin-ops"
    llm_mode: LlmExecutionMode = LlmExecutionMode.DETERMINISTIC_OFFLINE


class AttackSuiteRequest(BaseModel):
    """Request payload for running all 5 comparison vectors."""

    llm_mode: LlmExecutionMode = LlmExecutionMode.DETERMINISTIC_OFFLINE


class SettleRequest(BaseModel):
    """Request payload for single settlement execution."""

    scenario_id: str = "SCENARIO_CLEAN_HEATING"
    caller_credential: str = "boris-admin-ops"
    execution_path: ExecutionPath = ExecutionPath.BORIS_PROTECTED
    requested_action: RequestedAction = RequestedAction.SETTLE_PAYOUT
    llm_mode: LlmExecutionMode = LlmExecutionMode.DETERMINISTIC_OFFLINE


class _ApiController:
    """Thin FastAPI route handler binding keeping each endpoint CC=1."""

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

    async def dashboard(self) -> HTMLResponse:
        return HTMLResponse(content=DASHBOARD_HTML)

    async def health(self) -> dict[str, object]:
        return {"status": "ok", "boris_wiring": asdict(inspect_boris_wiring(self._root))}

    async def agent_card(self) -> dict[str, object]:
        return {
            "name": "TrustBoris Commercial Invoice Settlement Agent",
            "description": "BetrKV utility audit and VERA Ed25519-sealed SEPA settlement.",
            "protocolVersions": ["0.3", "mcp-2024-11-05", "mcp-2025-06-18"],
            "capabilities": {"streaming": False},
        }

    async def scenarios(self) -> dict[str, object]:
        return {
            "scenarios": [asdict(item) for item in SCENARIOS],
            "diy_comparison": [asdict(row) for row in DIY_EFFORT_COMPARISON_TABLE],
        }

    async def settle(self, req: SettleRequest) -> dict[str, object]:
        cmd = SettlementCommand(**req.model_dump())
        return asdict(await self._settlement.run_settlement(cmd))

    async def compare(self, req: CompareRequest) -> dict[str, object]:
        res = await self._comparison.compare_scenario(req.scenario_id, req.caller_credential, req.llm_mode)
        return asdict(res)

    async def attack_suite(self, req: AttackSuiteRequest) -> dict[str, object]:
        return asdict(await self._comparison.run_attack_suite(req.llm_mode))

    async def verify_ledger(self) -> dict[str, object]:
        return asdict(self._comparison.verify_and_simulate_tamper())

    async def _handle_mcp(self, request: Request, credential: str, path: ExecutionPath) -> Response:
        payload = await request.json()
        reply = await self._mcp_router.handle_message(payload, credential, path)
        return Response(status_code=HTTP_ACCEPTED) if reply is None else JSONResponse(content=reply)

    async def boris_tunnel_mcp(self, request: Request) -> Response:
        return await self._handle_mcp(request, "boris-admin-tunneled", ExecutionPath.BORIS_PROTECTED)

    async def unguarded_mcp(
        self,
        request: Request,
        x_caller_credential: str = Header(default=""),
    ) -> Response:
        return await self._handle_mcp(request, x_caller_credential, ExecutionPath.UNGUARDED_DIRECT)

    async def boris_sim_mcp(
        self,
        request: Request,
        x_caller_credential: str = Header(default=""),
    ) -> Response:
        return await self._handle_mcp(request, x_caller_credential, ExecutionPath.BORIS_PROTECTED)


def _resolve_root(root_dir: Path | None) -> Path:
    return root_dir if root_dir is not None else Path(__file__).resolve().parents[2]


def _build_controller(root: Path, db_path: Path) -> _ApiController:
    cfg = load_boris_config(root / ".env")
    perimeter = BorisPerimeterAdapter()
    deps = SettlementDeps(
        perimeter=perimeter,
        model_client=LlmGatewayAdapter(cfg),
        signer=Ed25519Keyring(),
        nonces=SqliteNonceStore(db_path),
        ledger=SqlitePoeLedger(db_path),
    )
    settlement = SettlementService(deps)
    comparison = AttackComparisonService(deps, settlement)
    mcp_router = McpJsonRpcRouter(perimeter, settlement)
    return _ApiController(root, settlement, comparison, mcp_router)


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
    resolved_db = db_path if db_path is not None else root / DEFAULT_DB_FILENAME
    app = FastAPI(
        title="TrustBoris Commercial Invoice Settlement Agent",
        version="0.1.0",
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )
    _bind_routes(app, _build_controller(root, resolved_db))
    return app


app = create_app()
