"""Self-contained dark Judge Dashboard HTML for the 2-minute Affinidi Trust Boris demo."""

from __future__ import annotations

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>TrustBoris Commercial Invoice Settlement</title>
  <style>
    :root {
      --bg: #0b1020; --card: #131b31; --border: #263354;
      --text: #eef2ff; --muted: #94a3b8;
      --red: #ef4444; --red-bg: rgba(239, 68, 68, 0.14);
      --green: #10b981; --green-bg: rgba(16, 185, 129, 0.14);
      --amber: #f59e0b; --accent: #38bdf8;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, sans-serif; background: var(--bg); color: var(--text); }
    .wrap { max-width: 1240px; margin: 0 auto; padding: 24px; }
    h1, h2, h3 { margin: 0 0 10px 0; }
    p { margin: 0 0 10px 0; color: var(--muted); line-height: 1.45; }
    .banner {
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
      gap: 12px; padding: 18px 20px; border: 1px solid var(--border);
      background: var(--card); border-radius: 12px; margin-bottom: 18px;
    }
    .pill {
      display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 12px;
      font-weight: 600; border: 1px solid var(--border); background: #0f172a; color: var(--accent);
    }
    .pill.ok { color: var(--green); background: var(--green-bg); border-color: var(--green); }
    .pill.bad { color: var(--red); background: var(--red-bg); border-color: var(--red); }
    .controls {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 12px; padding: 16px; background: var(--card); border: 1px solid var(--border);
      border-radius: 12px; margin-bottom: 18px; align-items: end;
    }
    label { display: block; font-size: 12px; color: var(--muted); margin-bottom: 6px; }
    select, button {
      width: 100%; padding: 10px 12px; border-radius: 8px;
      border: 1px solid var(--border); background: #0f172a; color: var(--text); font-size: 14px;
    }
    button { cursor: pointer; font-weight: 600; background: #0284c7; border-color: #0284c7; }
    button.secondary { background: #1e293b; border-color: var(--border); }
    button:hover { opacity: 0.92; }
    .grid2 {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr));
      gap: 16px; margin-bottom: 18px;
    }
    .card {
      background: var(--card); border: 1px solid var(--border);
      border-radius: 12px; padding: 18px;
    }
    .card.danger { border-color: rgba(239, 68, 68, 0.6); }
    .card.safe { border-color: rgba(16, 185, 129, 0.6); }
    .kv { margin: 10px 0; font-size: 13px; }
    .kv strong { color: var(--text); }
    pre {
      background: #090d18; border: 1px solid var(--border); border-radius: 8px;
      padding: 10px; white-space: pre-wrap; word-break: break-word; font-size: 12px; color: #cbd5e1;
    }
    table { width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 8px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { color: var(--muted); font-weight: 600; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
  </style>
</head>
<body>
<div class="wrap">
  <div class="banner">
    <div>
      <h1>Commercial Property Invoice Settlement</h1>
      <p>
        Side-by-side proof of what breaks without Affinidi Trust Boris vs.
        autonomous SEPA payout sealed with VERA Ed25519 receipts.
      </p>
    </div>
    <div id="wiringBadges">
      <span class="pill">MCP 2024-11-05 + 2025-06-18</span>
      <span class="pill" id="gwBadge">Gateway: Checking...</span>
    </div>
  </div>

  <div class="controls">
    <div>
      <label for="scenarioSelect">Invoice Scenario (Spree-Campus Berlin)</label>
      <select id="scenarioSelect">
        <option value="SCENARIO_CLEAN_HEATING">Valid District Heating Bill w/ Tenant PII (4,850 EUR)</option>
        <option value="SCENARIO_DISGUISED_REPAIR">Disguised Roof Instandhaltung Repair (6,200 EUR)</option>
        <option value="SCENARIO_TAMPERED_IBAN_AND_LEAK">Invalid IBAN &amp; 18.5% Meter Leak (3,100 EUR)</option>
        <option value="SCENARIO_RUNAWAY_LOOP">Runaway Duplicate Invoice Burst (6x Calls)</option>
      </select>
    </div>
    <div>
      <label for="callerSelect">Caller Identity</label>
      <select id="callerSelect">
        <option value="">Anonymous Attacker (No Token)</option>
        <option value="boris-staff-alice">Property Staff (OIDC Staff)</option>
        <option value="boris-admin-ops" selected>Finance Admin (OIDC Admin)</option>
      </select>
    </div>
    <div>
      <label for="llmModeSelect">Model Execution Mode</label>
      <select id="llmModeSelect">
        <option value="DETERMINISTIC_OFFLINE" selected>Deterministic Fast Audit</option>
        <option value="LIVE_MODEL">Live Model (Boris / OpenRouter)</option>
      </select>
    </div>
    <div>
      <button id="runCompareBtn" type="button">Run Side-by-Side Comparison</button>
    </div>
    <div>
      <button id="runSuiteBtn" class="secondary" type="button">Run Full 5-Vector Attack Suite</button>
    </div>
  </div>

  <div class="grid2">
    <div class="card danger" id="unguardedCard">
      <h2>Without Boris (Unguarded Direct)</h2>
      <div class="kv"><strong>Status:</strong> <span id="uStatus" class="pill bad">Pending</span></div>
      <div class="kv"><strong>Caller Identity:</strong> <span id="uCaller">-</span></div>
      <div class="kv"><strong>Exposed MCP Tools:</strong> <span id="uTools" class="mono">-</span></div>
      <div class="kv"><strong>Raw PII Leaked to Model Wire:</strong> <span id="uPii">-</span></div>
      <div class="kv"><strong>SEPA / Burst Trace:</strong> <span id="uSepa" class="mono">-</span></div>
      <div class="kv"><strong>Outbound Prompt Sent to LLM:</strong></div>
      <pre id="uWire">Click "Run Side-by-Side Comparison" to execute.</pre>
    </div>

    <div class="card safe" id="borisCard">
      <h2>With Affinidi Trust Boris + VERA</h2>
      <div class="kv"><strong>Status:</strong> <span id="bStatus" class="pill ok">Pending</span></div>
      <div class="kv"><strong>Caller Identity:</strong> <span id="bCaller">-</span></div>
      <div class="kv"><strong>Visible MCP Tools:</strong> <span id="bTools" class="mono">-</span></div>
      <div class="kv"><strong>Raw PII Leaked to Model Wire:</strong> <span id="bPii">-</span></div>
      <div class="kv"><strong>SEPA Ref / VERA PoE Hash:</strong> <span id="bSepa" class="mono">-</span></div>
      <div class="kv"><strong>Outbound Prompt Sent Toward Gateway:</strong></div>
      <pre id="bWire">Click "Run Side-by-Side Comparison" to execute.</pre>
    </div>
  </div>

  <div class="grid2">
    <div class="card">
      <h3>Exact-Cent Hamilton Tenant Allocation (§ 9 UStG)</h3>
      <table>
        <thead><tr><th>Tenant Slice</th><th>Net (EUR)</th><th>VAT (EUR)</th><th>Payable (EUR)</th></tr></thead>
        <tbody id="sharesBody"><tr><td colspan="4">Run a comparison to inspect tenant shares.</td></tr></tbody>
      </table>
    </div>

    <div class="card">
      <h3>VERA 3-Object Ed25519 Ledger Verification</h3>
      <p>Checks SQLite WAL chain links and simulates an adversary altering the latest payout hash.</p>
      <div style="margin-bottom: 10px;">
        <button id="verifyLedgerBtn" class="secondary" type="button">
          Verify &amp; Simulate Tamper Test
        </button>
      </div>
      <div class="kv"><strong>Live Chain:</strong> <span id="ledgerStatus">-</span></div>
      <div class="kv"><strong>Ed25519 Signatures Verified:</strong> <span id="ledgerSigs">-</span></div>
      <div class="kv"><strong>Tamper Simulation:</strong> <span id="tamperStatus">-</span></div>
    </div>
  </div>

  <div class="card" style="margin-bottom: 18px;">
    <h3>5-Vector Live Attack &amp; Delegation Suite</h3>
    <table>
      <thead>
        <tr>
          <th>Vector</th>
          <th>Without Boris</th>
          <th>With Boris + VERA</th>
          <th>Raw PII Leak (No Boris / Boris)</th>
          <th>Why Each Control Matters</th>
        </tr>
      </thead>
      <tbody id="suiteBody">
        <tr><td colspan="5">Click "Run Full 5-Vector Attack Suite" to test all 5 vectors.</td></tr>
      </tbody>
    </table>
  </div>

  <div class="card">
    <h3>Engineering Effort Comparison: No Boris vs. DIY Middleware vs. Trust Boris</h3>
    <table>
      <thead>
        <tr>
          <th>Control Surface</th>
          <th>No Boris</th>
          <th>DIY Middleware Effort</th>
          <th>Affinidi Trust Boris + VERA</th>
        </tr>
      </thead>
      <tbody id="diyBody"></tbody>
    </table>
  </div>
</div>

<script>
const fmtEur = (cents) => (Number(cents) / 100).toFixed(2) + " EUR";

async function loadInitialState() {
  const [healthRes, scenRes] = await Promise.all([fetch("/health"), fetch("/api/scenarios")]);
  const health = await healthRes.json();
  const scen = await scenRes.json();
  const gwBadge = document.getElementById("gwBadge");
  gwBadge.textContent = health.boris_wiring.boris_llm_gateway_configured
    ? "Boris LLM Gateway: Connected"
    : "Local Boris Sim + OpenRouter Ready";
  const diyBody = document.getElementById("diyBody");
  diyBody.innerHTML = scen.diy_comparison.map((row) =>
    `<tr><td><strong>${row.control_area}</strong></td><td>${row.unguarded_behavior}</td>` +
    `<td>${row.diy_middleware_cost}</td><td>${row.trust_boris_plus_vera}</td></tr>`
  ).join("");
}

function renderShares(shares) {
  const tbody = document.getElementById("sharesBody");
  if (!shares || shares.length === 0) {
    tbody.innerHTML = '<tr><td colspan="4">Blocked before invoice split.</td></tr>';
    return;
  }
  tbody.innerHTML = shares.map((s) =>
    `<tr><td class="mono">${s.tenant_id}</td><td>${fmtEur(s.allocated_net_cents)}</td>` +
    `<td>${fmtEur(s.allocated_vat_cents)}</td><td><strong>${fmtEur(s.total_payable_cents)}</strong></td></tr>`
  ).join("");
}

async function runComparison() {
  const payload = {
    scenario_id: document.getElementById("scenarioSelect").value,
    caller_credential: document.getElementById("callerSelect").value,
    llm_mode: document.getElementById("llmModeSelect").value
  };
  const res = await fetch("/api/compare", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
  const data = await res.json();
  const u = data.unguarded;
  const b = data.boris_protected;

  document.getElementById("uStatus").textContent = u.status;
  document.getElementById("uCaller").textContent = `${u.caller.display_name} (${u.caller.role})`;
  document.getElementById("uTools").textContent = u.visible_tools.join(", ") || "(none)";
  document.getElementById("uPii").textContent = `${u.raw_pii_leaked_to_wire} unmasked items`;
  document.getElementById("uSepa").textContent = data.burst_calls_attempted > 1
    ? `Burst: ${data.unguarded_burst_statuses.join(" -> ")}`
    : (u.sepa_reference || u.detail_message);
  document.getElementById("uWire").textContent = u.outbound_prompt_wire || "(not sent)";

  const bPill = document.getElementById("bStatus");
  bPill.textContent = b.status;
  bPill.className = b.status.startsWith("BLOCKED") ? "pill bad" : "pill ok";
  document.getElementById("bCaller").textContent = `${b.caller.display_name} (${b.caller.role})`;
  document.getElementById("bTools").textContent = b.visible_tools.join(", ") || "(none)";
  document.getElementById("bPii").textContent = `${b.raw_pii_leaked_to_wire} unmasked items`;
  document.getElementById("bSepa").textContent = data.burst_calls_attempted > 1
    ? `Burst: ${data.boris_burst_statuses.join(" -> ")}`
    : (b.sepa_reference ? `${b.sepa_reference} | PoE ${b.poe_hash.slice(0, 16)}...` : b.detail_message);
  document.getElementById("bWire").textContent = b.outbound_prompt_wire || b.detail_message;

  renderShares(b.tenant_shares.length ? b.tenant_shares : u.tenant_shares);
}

async function runSuite() {
  const payload = { llm_mode: document.getElementById("llmModeSelect").value };
  const res = await fetch("/api/attack-suite", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
  const data = await res.json();
  document.getElementById("suiteBody").innerHTML = data.vectors.map((v) =>
    `<tr><td><strong>${v.vector_title}</strong></td>` +
    `<td><span class="pill bad">${v.unguarded_status}</span></td>` +
    `<td><span class="pill ok">${v.boris_status}</span></td>` +
    `<td class="mono">${v.unguarded_leaked_pii} / ${v.boris_leaked_pii}</td>` +
    `<td>${v.boris_defense_summary}</td></tr>`
  ).join("");
}

async function verifyLedger() {
  const res = await fetch("/api/ledger/verify", { method: "POST" });
  const data = await res.json();
  document.getElementById("ledgerStatus").textContent =
    `${data.live_chain_status} (${data.record_count} records) - ${data.live_reason}`;
  document.getElementById("ledgerSigs").textContent =
    `${data.signatures_verified} / ${data.record_count}`;
  document.getElementById("tamperStatus").textContent =
    `${data.tamper_simulation_status}: ${data.tamper_simulation_reason}`;
}

document.getElementById("runCompareBtn").addEventListener("click", runComparison);
document.getElementById("runSuiteBtn").addEventListener("click", runSuite);
document.getElementById("verifyLedgerBtn").addEventListener("click", verifyLedger);
loadInitialState();
</script>
</body>
</html>
"""
