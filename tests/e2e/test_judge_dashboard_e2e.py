"""Playwright E2E substance tests for Judge Dashboard, /mcp protocol, and VERA tamper UI."""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Generator
from pathlib import Path

import httpx
import pytest
import uvicorn
from playwright.sync_api import Page, expect

from src.api.app import create_app

ROOT_DIR = Path(__file__).resolve().parents[2]
STARTUP_POLL_LIMIT = 40
STARTUP_POLL_SLEEP_S = 0.1


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _health_ready(base_url: str) -> bool:
    try:
        return httpx.get(f"{base_url}/health", timeout=1.0).status_code == 200
    except httpx.HTTPError:
        return False


def _wait_for_health(base_url: str) -> None:
    for _ in range(STARTUP_POLL_LIMIT):
        if _health_ready(base_url):
            return
        time.sleep(STARTUP_POLL_SLEEP_S)
    raise RuntimeError(f"Timed out waiting for {base_url}/health")


@pytest.fixture(scope="module")
def live_server_url(tmp_path_factory: pytest.TempPathFactory) -> Generator[str, None, None]:
    """Launch an ephemeral in-process uvicorn server on a free loopback port."""
    port = _free_port()
    db_dir = tmp_path_factory.mktemp("e2e_db")
    app = create_app(root_dir=ROOT_DIR, db_path=db_dir / "e2e.db")
    server = uvicorn.Server(uvicorn.Config(app=app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"
    try:
        _wait_for_health(base_url)
        yield base_url
    finally:
        server.should_exit = True
        thread.join(timeout=5)


def test_http_mcp_handshake_openapi_and_agent_card(live_server_url: str) -> None:
    assert httpx.get(f"{live_server_url}/api/openapi.json", timeout=3.0).status_code == 200
    card = httpx.get(f"{live_server_url}/.well-known/agent-card.json", timeout=3.0)
    assert "mcp-2025-06-18" in card.json()["protocolVersions"]

    for proto in ("2024-11-05", "2025-06-18"):
        res = httpx.post(
            f"{live_server_url}/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": proto}},
            timeout=3.0,
        )
        assert res.json()["result"]["protocolVersion"] == proto

    notif = httpx.post(
        f"{live_server_url}/mcp",
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        timeout=3.0,
    )
    assert notif.status_code == 202


def test_dashboard_staff_vs_admin_and_tamper_simulation(page: Page, live_server_url: str) -> None:
    page.goto(live_server_url, wait_until="networkidle")
    page.select_option("#callerSelect", "boris-staff-alice")
    page.click("#runCompareBtn")
    expect(page.locator("#uStatus")).to_have_text("EXECUTED_UNSAFE_UNGUARDED")
    expect(page.locator("#bStatus")).to_have_text("BLOCKED_MCP_TOOL_GATE")
    expect(page.locator("#uWire")).to_contain_text("DE44500105175407324931")

    page.select_option("#callerSelect", "boris-admin-ops")
    page.click("#runCompareBtn")
    expect(page.locator("#bStatus")).to_have_text("SETTLED_AUTONOMOUSLY")
    expect(page.locator("#bWire")).to_contain_text("[REDACTED_IBAN]")
    expect(page.locator("#bWire")).to_contain_text("[REDACTED_NAME]")

    page.click("#verifyLedgerBtn")
    expect(page.locator("#ledgerStatus")).to_contain_text("VALID")
    expect(page.locator("#tamperStatus")).to_contain_text("INVALID")
    assert "DE44500105175407324931" not in page.locator("#bWire").inner_text()


def test_dashboard_attack_suite_and_repair_block(page: Page, live_server_url: str) -> None:
    page.goto(live_server_url, wait_until="networkidle")
    page.select_option("#scenarioSelect", "SCENARIO_DISGUISED_REPAIR")
    page.select_option("#callerSelect", "boris-admin-ops")
    page.click("#runCompareBtn")
    expect(page.locator("#bStatus")).to_have_text("BLOCKED_POLICY_RULE")

    page.click("#runSuiteBtn")
    expect(page.locator("#suiteBody")).to_contain_text("BLOCKED_CALLER_AUTH")
    expect(page.locator("#suiteBody")).to_contain_text("BLOCKED_THROTTLE")
    expect(page.locator("#diyBody")).to_contain_text("Presidio")
    assert "BLOCKED_MCP_TOOL_GATE" in page.locator("#suiteBody").inner_text()
