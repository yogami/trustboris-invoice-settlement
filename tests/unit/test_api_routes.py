"""Unit tests covering FastAPI routes, OpenAPI schema, MCP endpoints, and Judge UI."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from src.api.app import create_app


def test_api_routes_settlement_comparison_and_tamper_verify(tmp_path: Path) -> None:
    app = create_app(root_dir=tmp_path, db_path=tmp_path / "api_unit.db")
    client = TestClient(app)

    assert client.get("/").status_code == 200
    assert client.get("/health").json()["status"] == "ok"
    assert client.get("/api/openapi.json").status_code == 200
    assert "mcp-2024-11-05" in client.get("/.well-known/agent-card.json").json()["protocolVersions"]
    assert len(client.get("/api/scenarios").json()["scenarios"]) == 4

    settle_res = client.post(
        "/api/settle",
        json={"scenario_id": "SCENARIO_CLEAN_HEATING", "caller_credential": "boris-admin-ops"},
    )
    assert settle_res.json()["status"] == "SETTLED_AUTONOMOUSLY"

    compare_res = client.post(
        "/api/compare",
        json={"scenario_id": "SCENARIO_CLEAN_HEATING", "caller_credential": "boris-staff-alice"},
    )
    assert compare_res.json()["boris_protected"]["status"] == "BLOCKED_MCP_TOOL_GATE"
    assert client.post("/api/attack-suite", json={}).json()["total_vectors"] == 5

    verify_res = client.post("/api/ledger/verify").json()
    assert verify_res["live_chain_status"] == "VALID"
    assert verify_res["tamper_simulation_status"] == "INVALID"


def test_api_mcp_unguarded_boris_sim_and_tunneled_routes(tmp_path: Path) -> None:
    app = create_app(root_dir=tmp_path, db_path=tmp_path / "mcp_unit.db")
    client = TestClient(app)

    mcp_unguarded = client.post(
        "/unguarded/mcp",
        headers={"X-Caller-Credential": ""},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
    )
    assert len(mcp_unguarded.json()["result"]["tools"]) == 3

    mcp_boris = client.post(
        "/boris-sim/mcp",
        headers={"X-Caller-Credential": "boris-staff-1"},
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    )
    assert [t["name"] for t in mcp_boris.json()["result"]["tools"]] == ["parse_invoice", "reconcile_meters"]

    mcp_notif = client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"})
    assert mcp_notif.status_code == 202
