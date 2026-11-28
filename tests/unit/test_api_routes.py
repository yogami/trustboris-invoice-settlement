"""Unit tests covering FastAPI routes, 3-mode comparison, custom invoice API, and MCP errors."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.api.app import create_app


def test_api_three_mode_compare_custom_invoice_and_ledger_verify(tmp_path: Path) -> None:
    app = create_app(root_dir=tmp_path, db_path=tmp_path / "api_unit.db")
    client = TestClient(app)

    assert client.get("/").status_code == 200
    assert client.get("/health").json()["status"] == "ok"
    assert len(client.get("/api/scenarios").json()["scenarios"]) == 5

    comp = client.post(
        "/api/compare",
        json={"scenario_id": "SCENARIO_CLEAN_HEATING", "caller_credential": "boris-admin-ops"},
    ).json()
    assert comp["diy_kernel"]["status"] == "PAUSED_HUMAN_APPROVAL"
    assert comp["boris_protected"]["status"] == "SETTLED_AUTONOMOUSLY"

    custom = client.post(
        "/api/settle",
        json={
            "scenario_id": "CUSTOM_INVOICE",
            "caller_credential": "boris-admin-ops",
            "execution_path": "BORIS_PROTECTED",
            "requested_action": "SETTLE_PAYOUT",
            "custom_invoice": {
                "invoice_id": "INV-LIVE-777",
                "vendor_name": "Berliner Fernwaerme Netz GmbH",
                "vendor_iban": "DE89370400440532013000",
                "gross_cents": 238000,
                "vat_rate_pct": 19,
                "raw_memo": "Custom heating bill for Sabine Krueger",
            },
        },
    ).json()
    assert custom["status"] == "SETTLED_AUTONOMOUSLY"
    verify = client.post("/api/ledger/verify").json()
    assert verify["live_chain_status"] == "VALID"
    assert verify["signatures_verified"] == 3


def test_api_mcp_malformed_json_distinct_tools_and_remote_auth(tmp_path: Path) -> None:
    app = create_app(root_dir=tmp_path, db_path=tmp_path / "mcp_unit.db")
    client = TestClient(app)

    bad_json = client.post("/mcp", content=b"{bad", headers={"Content-Type": "application/json"})
    assert bad_json.status_code == 200
    assert bad_json.json()["error"]["code"] == -32700

    tunnel_hdrs = {"X-Boris-Tunnel": "1"}
    parsed = client.post(
        "/mcp",
        headers=tunnel_hdrs,
        json={"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "parse_invoice"}},
    ).json()
    assert "masked_iban_count" in parsed["result"]["content"][0]["text"]

    reconciled = client.post(
        "/mcp",
        headers=tunnel_hdrs,
        json={"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "reconcile_meters"}},
    ).json()
    assert "tenant_shares" in reconciled["result"]["content"][0]["text"]

    remote_denied = client.post(
        "/mcp",
        headers={"X-Forwarded-For": "203.0.113.10"},
        json={"jsonrpc": "2.0", "id": 12, "method": "tools/list"},
    ).json()
    assert remote_denied["result"]["tools"] == []


def test_api_mcp_boris_proxy_host_requires_explicit_opt_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    app = create_app(root_dir=tmp_path, db_path=tmp_path / "mcp_proxy.db")
    client = TestClient(app)
    hdrs = {
        "x-forwarded-host": "teal-cobalt-5174.proxy-01.asp.pool.boris-md.usw1.affinidi.io",
        "x-gateway-trace-id": "t-1",
    }
    denied = client.post("/mcp", headers=hdrs, json={"jsonrpc": "2.0", "id": 20, "method": "tools/list"}).json()
    assert denied["result"]["tools"] == []

    monkeypatch.setenv("BORIS_LOCAL_TUNNEL_HOST", "teal-cobalt-5174.proxy-01.asp.pool.boris-md.usw1.affinidi.io")
    allowed = client.post("/mcp", headers=hdrs, json={"jsonrpc": "2.0", "id": 21, "method": "tools/list"}).json()
    assert len(allowed["result"]["tools"]) == 3
