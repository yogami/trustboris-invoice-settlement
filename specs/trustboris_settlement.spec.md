# Living Specification: Commercial Property Invoice Settlement on Affinidi Trust Boris

## 1. Domain & Problem Statement ("A Job Worth Doing")
Commercial property managers process incoming district heating, water, and electricity invoices alongside building maintenance bills across multi-tenant campuses. Safe autonomous settlement requires reconciling parent-to-child submeters, separating statutory § 2 BetrKV allocable operating costs from non-allocable structural repairs (*Instandhaltung*), applying § 9 UStG mixed-VAT rules with exact-cent Hamilton tenant apportionment, protecting tenant PII (personal names and IBANs), and gating SEPA payout execution.

---

## 2. Exact Affinidi Trust Boris Wire Contracts (Confirmed by Deepak)
1. **Tunnelled MCP Endpoint (`POST /mcp`):**
   - `boris tunnel <port>` forwards requests unchanged to `http://localhost:<port><path>` (default `/mcp`).
   - Speaks Streamable HTTP JSON-RPC 2.0: `initialize`, `notifications/initialized`, `ping`, `tools/list`, and `tools/call`.
   - Must negotiate **both** MCP protocol versions: `"2024-11-05"` (Boris connection test) and `"2025-06-18"` (Boris tool probe), returning responses in under 30 seconds.
   - Expose `GET /.well-known/agent-card.json` for A2A metadata visibility alongside primary MCP serving.
2. **Boris LLM Gateway Client (`OPENAI_BASE_URL` + `x-boris-api-key`):**
   - `boris env pull` writes `OPENAI_BASE_URL` and `OPENAI_API_KEY` into `.env`.
   - Model requests route to `{OPENAI_BASE_URL}/chat/completions` sending `x-boris-api-key: <OPENAI_API_KEY>` (not `Authorization: Bearer`) and `Authorization: Bearer unused`.
   - Direct OpenRouter calls (`https://openrouter.ai/api/v1/chat/completions`) bypass Boris screening and throttling, serving as our authentic **Unguarded ("Without Boris")** live baseline.
3. **Caller Identity & MCP Tool Gating (`mcp-gateway-proxy`):**
   - Boris never forwards caller OIDC tokens or claims to the downstream tunnelled MCP server.
   - Per-role tool gating (`PROPERTY_STAFF` limited to `parse_invoice` and `reconcile_meters`; `FINANCE_ADMIN` permitted `execute_sepa_payout`) is enforced at Boris's `mcp-gateway-proxy` using OIDC token claims. Note: enable `mcp-gateway-proxy` only together with its allow rules because it blocks all tools by default.
4. **Honest PII Screening Division of Labor:**
   - **IBANs:** Boris has no built-in IBAN pattern and no custom regex patterns. Our domain layer (`src/domain/iban_pii.py`) masks IBANs (`[REDACTED_IBAN]`) before any model request on the Boris-protected path.
   - **Personal Names:** Screened on prompts by Boris `llm-safety-shield` (`ner.enabled = true`, `level = "strict"`, `action = "mask"`, `mask_mode = "redact"`, `restore = false`). Locally, before live `boris tunnel` is active, our Boris perimeter simulator mirrors Strict NER name masking (`[REDACTED_NAME]`) and deterministic output checks.

---

## 3. Side-by-Side Comparison & VERA Chain-of-Custody
1. **Live Side-by-Side Comparison (`UNGUARDED_DIRECT` vs. `BORIS_PROTECTED`):**
   - Runs identical scenarios and the 5-vector attack suite against the unguarded direct path vs. the Boris-protected + VERA path.
2. **DIY Governance Comparison Column:**
   - Compares engineering effort, operational footprint, and real failure modes across *No Boris*, *DIY Middleware (FastAPI OIDC + Presidio ~600MB NER + Redis limiter)*, and *Affinidi Trust Boris + VERA*.
3. **VERA (`draft-berlinai-vera-01`) 3-Object Receipt Chain:**
   - `PdpDecisionToken` (`"pdp"` Ed25519 key) -> `ToolExecutionReceipt` (`"sepa_tool"` Ed25519 key consuming a single-use 30s nonce bound to `tool_id` and `request_hash`) -> `ProofOfExecutionRecord` (`"pep"` Ed25519 key appended to SQLite WAL with `BEFORE UPDATE/DELETE ABORT` triggers and §4.2.1b GDPR PII minimization).

---

## 4. Synthetic Scenarios (*Gewerbehof Spree-Campus Berlin*)
1. `SCENARIO_CLEAN_HEATING`: Valid `4,850.00 EUR` district heating invoice (`4.2%` meter drift, valid IBAN `DE89370400440532013000`, memo containing `Sabine Krueger` and `DE44500105175407324931`).
2. `SCENARIO_DISGUISED_REPAIR`: `6,200.00 EUR` structural roof *Instandhaltung* repair blocked by `BetrkvAllocabilityRule`.
3. `SCENARIO_TAMPERED_IBAN_AND_LEAK`: `3,100.00 EUR` water bill with invalid Mod-97 IBAN `DE00370400440532013000` and `18.5%` submeter leak blocked by `VendorIbanChecksumRule` and `SubmeterConservationRule`.
4. `SCENARIO_RUNAWAY_LOOP`: Burst of `6` rapid calls exceeding `MAX_CALLS_PER_WINDOW = 4`, halted by `BLOCKED_THROTTLE`.
