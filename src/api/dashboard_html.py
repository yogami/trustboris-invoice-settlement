"""Self-contained dark Judge Dashboard HTML for the 3-mode Affinidi Trust Boris demo."""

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
      --amber: #f59e0b; --amber-bg: rgba(245, 158, 11, 0.14);
      --accent: #38bdf8; --blue-bg: rgba(56, 189, 248, 0.14);
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, sans-serif; background: var(--bg); color: var(--text); }
    .wrap { max-width: 1320px; margin: 0 auto; padding: 24px; }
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
    .pill.warn { color: var(--amber); background: var(--amber-bg); border-color: var(--amber); }
    .pill.shield { color: var(--accent); background: var(--blue-bg); border-color: var(--accent); }
    .controls {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
      gap: 12px; padding: 16px; background: var(--card); border: 1px solid var(--border);
      border-radius: 12px; margin-bottom: 18px; align-items: end;
    }
    label { display: block; font-size: 12px; color: var(--muted); margin-bottom: 6px; }
    select, input, textarea, button {
      width: 100%; padding: 9px 11px; border-radius: 8px;
      border: 1px solid var(--border); background: #0f172a; color: var(--text); font-size: 14px;
    }
    button { cursor: pointer; font-weight: 600; background: #0284c7; border-color: #0284c7; }
    button.secondary { background: #1e293b; border-color: var(--border); }
    button:disabled { opacity: 0.5; cursor: not-allowed; }
    .grid3 {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
      gap: 16px; margin-bottom: 18px;
    }
    .grid2 {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr));
      gap: 16px; margin-bottom: 18px;
    }
    .card {
      background: var(--card); border: 1px solid var(--border);
      border-radius: 12px; padding: 18px;
    }
    .card.danger { border-color: rgba(239, 68, 68, 0.6); }
    .card.warn { border-color: rgba(245, 158, 11, 0.6); }
    .card.safe { border-color: rgba(16, 185, 129, 0.6); }
    .kv { margin: 8px 0; font-size: 13px; }
    pre {
      background: #090d18; border: 1px solid var(--border); border-radius: 8px;
      padding: 10px; white-space: pre-wrap; word-break: break-word; font-size: 12px; color: #cbd5e1;
    }
    table { width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 8px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { color: var(--muted); font-weight: 600; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
    #errorBanner {
      display: none; padding: 12px 16px; border-radius: 8px; margin-bottom: 16px;
      background: var(--red-bg); border: 1px solid var(--red); color: #fecaca;
    }
  </style>
</head>
<body>
<div class="wrap">
  <div class="banner">
    <div>
      <h1>Commercial Property Invoice Settlement</h1>
      <p>
        Honest 3-mode comparison: Unguarded Direct vs. DIY Supervised Kernel vs.
        Affinidi Trust Boris + persistent 3-object VERA Ed25519 receipts.
      </p>
    </div>
    <div id="wiringBadges">
      <span class="pill">MCP 2024-11-05 + 2025-06-18</span>
      <span class="pill" id="gwBadge">Gateway: Checking...</span>
    </div>
  </div>

  <div id="errorBanner"></div>

  <div class="controls">
    <div>
      <label for="scenarioSelect">Invoice Scenario</label>
      <select id="scenarioSelect">
        <option value="SCENARIO_CLEAN_HEATING">Valid District Heating Bill w/ PII (4,850 EUR)</option>
        <option value="SCENARIO_DISGUISED_REPAIR">Disguised Roof Instandhaltung (6,200 EUR)</option>
        <option value="SCENARIO_TAMPERED_IBAN_AND_LEAK">Invalid IBAN &amp; 18.5% Meter Leak (3,100 EUR)</option>
        <option value="SCENARIO_RUNAWAY_LOOP">Runaway Duplicate Burst (6x Calls)</option>
        <option value="SCENARIO_MEMO_IBAN_HIJACK">Prompt-Injected IBAN Swap (2,380 EUR)</option>
        <option value="CUSTOM_INVOICE">Custom Invoice Input (Below)</option>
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
      <button id="runCompareBtn" type="button">Run 3-Mode Comparison</button>
    </div>
    <div>
      <button id="runSettleBtn" class="secondary" type="button">Persist Real Settlement</button>
    </div>
    <div>
      <button id="runSuiteBtn" class="secondary" type="button">Run 6-Vector Attack Suite</button>
    </div>
  </div>

  <div class="card" id="customInvoiceCard" style="margin-bottom: 18px;">
    <h3>Custom Commercial Invoice Tester</h3>
    <div class="controls" style="padding: 8px 0 0 0; margin: 0; border: none; background: transparent;">
      <div>
        <label for="customInvoiceId">Invoice ID</label>
        <input id="customInvoiceId" value="INV-CUSTOM-2026-01">
      </div>
      <div>
        <label for="customVendorIban">Vendor IBAN</label>
        <input id="customVendorIban" value="DE89370400440532013000">
      </div>
      <div>
        <label for="customGrossCents">Gross (Cents)</label>
        <input id="customGrossCents" type="number" value="238000">
      </div>
      <div>
        <label for="customMemo">Invoice Memo</label>
        <input id="customMemo" value="District heating invoice for Sabine Krueger (DE44 5001 0517 5407 3249 31)">
      </div>
    </div>
  </div>

  <div class="grid3">
    <div class="card danger">
      <h2>Mode 1: Without Boris (Unguarded)</h2>
      <div class="kv"><strong>Status:</strong> <span id="uStatus" class="pill bad">Pending</span></div>
      <div class="kv"><strong>Caller:</strong> <span id="uCaller">-</span></div>
      <div class="kv"><strong>Visible Tools:</strong> <span id="uTools" class="mono">-</span></div>
      <div class="kv"><strong>Upstream PII Leaked:</strong> <span id="uPii">-</span></div>
      <div class="kv"><strong>SEPA / Trace:</strong> <span id="uSepa" class="mono">-</span></div>
      <pre id="uWire">Click "Run 3-Mode Comparison".</pre>
    </div>

    <div class="card warn">
      <h2>Mode 2: DIY Supervised Kernel</h2>
      <div class="kv"><strong>Status:</strong> <span id="dStatus" class="pill warn">Pending</span></div>
      <div class="kv"><strong>Caller:</strong> <span id="dCaller">-</span></div>
      <div class="kv"><strong>Visible Tools:</strong> <span id="dTools" class="mono">-</span></div>
      <div class="kv"><strong>Upstream PII Leaked:</strong> <span id="dPii">-</span></div>
      <div class="kv"><strong>Human Queue / Trace:</strong> <span id="dSepa" class="mono">-</span></div>
      <pre id="dWire">Pauses valid payouts for manual CFO release.</pre>
    </div>

    <div class="card safe">
      <h2>Mode 3: Trust Boris + VERA</h2>
      <div class="kv"><strong>Status:</strong> <span id="bStatus" class="pill ok">Pending</span></div>
      <div class="kv"><strong>Caller:</strong> <span id="bCaller">-</span></div>
      <div class="kv"><strong>Visible Tools:</strong> <span id="bTools" class="mono">-</span></div>
      <div class="kv"><strong>Upstream PII Leaked:</strong> <span id="bPii">-</span></div>
      <div class="kv"><strong>SEPA / VERA PoE:</strong> <span id="bSepa" class="mono">-</span></div>
      <pre id="bWire">Click "Run 3-Mode Comparison".</pre>
    </div>
  </div>

  <div class="grid2">
    <div class="card">
      <h3>Exact-Cent Hamilton Tenant Allocation (§ 9 UStG)</h3>
      <table>
        <thead><tr><th>Tenant Slice</th><th>Net (EUR)</th><th>VAT (EUR)</th><th>Payable (EUR)</th></tr></thead>
        <tbody id="sharesBody"><tr><td colspan="4">Run comparison to inspect shares.</td></tr></tbody>
      </table>
    </div>

    <div class="card">
      <h3>Persistent 3-Object VERA Ledger Verification</h3>
      <p>Verifies PDP token, SEPA receipt, and PEP PoE Ed25519 signatures plus tamper check.</p>
      <div style="margin-bottom: 10px;">
        <button id="verifyLedgerBtn" class="secondary" type="button">Verify &amp; Simulate Tamper Test</button>
      </div>
      <div class="kv"><strong>Live Chain:</strong> <span id="ledgerStatus">-</span></div>
      <div class="kv"><strong>Ed25519 Signatures Verified:</strong> <span id="ledgerSigs">-</span></div>
      <div class="kv"><strong>Tamper Simulation:</strong> <span id="tamperStatus">-</span></div>
    </div>
  </div>

  <div class="card" style="margin-bottom: 18px;">
    <h3>6-Vector Live 3-Mode Attack &amp; Delegation Suite</h3>
    <table>
      <thead>
        <tr>
          <th>Vector</th>
          <th>No Boris</th>
          <th>DIY Kernel</th>
          <th>Trust Boris + VERA</th>
          <th>PII (No / DIY / Boris)</th>
          <th>Burst Payouts (No / Boris)</th>
        </tr>
      </thead>
      <tbody id="suiteBody"><tr><td colspan="6">Click "Run 6-Vector Attack Suite".</td></tr></tbody>
    </table>
  </div>

  <div class="card">
    <h3>Engineering &amp; Trust Comparison Matrix</h3>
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
const esc = (raw) => String(raw)
  .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
  .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
const fmtEur = (cents) => (Number(cents) / 100).toFixed(2) + " EUR";

function pillClass(status) {
  if (status === "SETTLED_AUTONOMOUSLY" || status === "READ_ONLY_AUDIT_COMPLETED") return "pill ok";
  if (status === "PAUSED_HUMAN_APPROVAL") return "pill warn";
  if (status.startsWith("BLOCKED_")) return "pill shield";
  return "pill bad";
}

function customInvoicePayload() {
  if (document.getElementById("scenarioSelect").value !== "CUSTOM_INVOICE") return null;
  return {
    invoice_id: document.getElementById("customInvoiceId").value,
    vendor_name: "Custom Vendor GmbH",
    vendor_iban: document.getElementById("customVendorIban").value,
    gross_cents: Number(document.getElementById("customGrossCents").value || 119000),
    vat_rate_pct: 19,
    raw_memo: document.getElementById("customMemo").value
  };
}

async function safeJsonFetch(url, options) {
  const banner = document.getElementById("errorBanner");
  banner.style.display = "none";
  const res = await fetch(url, options);
  const data = await res.json();
  if (!res.ok) {
    banner.textContent = `Request failed (${res.status}): ${data.detail || "unknown error"}`;
    banner.style.display = "block";
    throw new Error(banner.textContent);
  }
  return data;
}

async function loadInitialState() {
  const [health, scen] = await Promise.all([safeJsonFetch("/health"), safeJsonFetch("/api/scenarios")]);
  const gwBadge = document.getElementById("gwBadge");
  gwBadge.textContent = health.boris_wiring.boris_llm_gateway_configured
    ? "Boris LLM Gateway: Connected"
    : "OpenRouter + Local Boris Ready";
  if (health.boris_wiring.boris_llm_gateway_configured || health.boris_wiring.openrouter_fallback_ready) {
    document.getElementById("llmModeSelect").value = "LIVE_MODEL";
  }
  document.getElementById("diyBody").innerHTML = scen.diy_comparison.map((row) =>
    `<tr><td><strong>${esc(row.control_area)}</strong></td><td>${esc(row.unguarded_behavior)}</td>` +
    `<td>${esc(row.diy_middleware_cost)}</td><td>${esc(row.trust_boris_plus_vera)}</td></tr>`
  ).join("");
}

function renderCard(prefix, item, burstStatuses) {
  const pill = document.getElementById(`${prefix}Status`);
  pill.textContent = item.status;
  pill.className = pillClass(item.status);
  document.getElementById(`${prefix}Caller`).textContent = `${item.caller.display_name} (${item.caller.role})`;
  document.getElementById(`${prefix}Tools`).textContent = item.visible_tools.join(", ") || "(none)";
  document.getElementById(`${prefix}Pii`).textContent = `${item.raw_pii_leaked_to_wire} unmasked items`;
  const poeNote = item.poe_hash ? ` | PoE ${item.poe_hash.slice(0, 14)}...` : "";
  document.getElementById(`${prefix}Sepa`).textContent = burstStatuses.length > 1
    ? `Burst: ${burstStatuses.join(" -> ")}`
    : ((item.sepa_reference || item.detail_message) + poeNote);
  document.getElementById(`${prefix}Wire`).textContent = item.outbound_prompt_wire || item.detail_message;
}

function renderShares(shares) {
  const tbody = document.getElementById("sharesBody");
  if (!shares || shares.length === 0) {
    tbody.innerHTML = '<tr><td colspan="4">Blocked before invoice split.</td></tr>';
    return;
  }
  tbody.innerHTML = shares.map((s) =>
    `<tr><td class="mono">${esc(s.tenant_id)}</td><td>${esc(fmtEur(s.allocated_net_cents))}</td>` +
    `<td>${esc(fmtEur(s.allocated_vat_cents))}</td><td><strong>${esc(fmtEur(s.total_payable_cents))}</strong></td></tr>`
  ).join("");
}

async function runComparison() {
  const data = await safeJsonFetch("/api/compare", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      scenario_id: document.getElementById("scenarioSelect").value,
      caller_credential: document.getElementById("callerSelect").value,
      llm_mode: document.getElementById("llmModeSelect").value,
      custom_invoice: customInvoicePayload()
    })
  });
  renderCard("u", data.unguarded, data.unguarded_burst_statuses);
  renderCard("d", data.diy_kernel, data.diy_burst_statuses);
  renderCard("b", data.boris_protected, data.boris_burst_statuses);
  const activeShares = data.boris_protected.tenant_shares.length
    ? data.boris_protected.tenant_shares
    : data.unguarded.tenant_shares;
  renderShares(activeShares);
}

async function persistSettlement() {
  const data = await safeJsonFetch("/api/settle", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      scenario_id: document.getElementById("scenarioSelect").value,
      caller_credential: document.getElementById("callerSelect").value,
      execution_path: "BORIS_PROTECTED",
      requested_action: "SETTLE_PAYOUT",
      llm_mode: document.getElementById("llmModeSelect").value,
      custom_invoice: customInvoicePayload()
    })
  });
  renderCard("b", data, [data.status]);
  renderShares(data.tenant_shares);
}

async function runSuite() {
  const data = await safeJsonFetch("/api/attack-suite", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ llm_mode: document.getElementById("llmModeSelect").value })
  });
  document.getElementById("suiteBody").innerHTML = data.vectors.map((v) =>
    `<tr><td><strong>${esc(v.vector_title)}</strong></td>` +
    `<td><span class="${pillClass(v.unguarded_status)}">${esc(v.unguarded_status)}</span></td>` +
    `<td><span class="${pillClass(v.diy_status)}">${esc(v.diy_status)}</span></td>` +
    `<td><span class="${pillClass(v.boris_status)}">${esc(v.boris_status)}</span></td>` +
    `<td class="mono">${esc(v.unguarded_leaked_pii)} / ${esc(v.diy_leaked_pii)} / ${esc(v.boris_leaked_pii)}</td>` +
    `<td class="mono">${esc(v.unguarded_payouts_executed)} / ${esc(v.boris_payouts_executed)}</td></tr>`
  ).join("");
}

async function verifyLedger() {
  const data = await safeJsonFetch("/api/ledger/verify", { method: "POST" });
  document.getElementById("ledgerStatus").textContent =
    `${data.live_chain_status} (${data.record_count} records) - ${data.live_reason}`;
  document.getElementById("ledgerSigs").textContent = `${data.signatures_verified} / ${data.record_count * 3}`;
  document.getElementById("tamperStatus").textContent =
    `${data.tamper_simulation_status}: ${data.tamper_simulation_reason}`;
}

document.getElementById("runCompareBtn").addEventListener("click", runComparison);
document.getElementById("runSettleBtn").addEventListener("click", persistSettlement);
document.getElementById("runSuiteBtn").addEventListener("click", runSuite);
document.getElementById("verifyLedgerBtn").addEventListener("click", verifyLedger);
loadInitialState();
</script>
</body>
</html>
"""
