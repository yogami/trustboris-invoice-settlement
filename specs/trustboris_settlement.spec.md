# Living Specification: Commercial Property Invoice Settlement on Affinidi Trust Boris

## 1. Domain and Problem Statement ("A Job Worth Doing")
Commercial property managers settle recurring district heating, water, and electricity invoices alongside building maintenance bills across multi-tenant campuses. Safe autonomous settlement reconciles distinct physical spaces and parent-to-child submeters, separates statutory `§ 2 BetrKV` allocable operating costs from non-allocable repairs (*Instandhaltung*), applies `§ 9 UStG` mixed-VAT rules with exact-cent Hamilton apportionment across leases and vacancy, masks spaced and contiguous IBANs plus tenant names, and enforces VERA cryptographic settlement idempotency.

---

## 2. Exact Affinidi Trust Boris Wire Contracts (Confirmed by Deepak)
1. **Tunnelled MCP Endpoint (`POST /mcp`):**
   - `boris tunnel 8000 --project <slug>` forwards requests unchanged to `http://localhost:8000/mcp` (the path is set in `boris_plan.json`; `--path` is not a `boris tunnel` CLI flag).
   - Speaks Streamable HTTP JSON-RPC 2.0: `initialize`, `notifications/initialized`, `ping`, `tools/list`, and `tools/call`. Returning malformed JSON yields JSON-RPC `-32700`.
   - Negotiates both MCP protocol versions (`"2024-11-05"` and `"2025-06-18"`), exposes distinct tool behaviors for `parse_invoice`, `reconcile_meters`, and `execute_sepa_payout`, and serves `GET /.well-known/agent-card.json`.
   - Loopback tunnel traffic (`127.0.0.1` / `::1` with `X-Boris-Tunnel: 1` or verified `X-Boris-Tunnel-Secret`) trusts Boris gateway per-caller auth and rate limiting instead of sharing one local 4-call bucket; remote callers require `X-Caller-Credential`.
2. **Boris LLM Gateway (`OPENAI_BASE_URL` + `x-boris-api-key`) and Fail-Closed Errors:**
   - Reloads `.env` dynamically (stripping quotes) so `boris env pull --add-gitignore` activates `x-boris-api-key: <OPENAI_API_KEY>` without restarting the server.
   - HTTP `429`, `401`/`403`, and `5xx`/timeouts map to typed `GatewayCallStatus` values (`THROTTLED_429`, `SHIELD_BLOCKED_403`, `GATEWAY_ERROR`) and fail CLOSED (`BLOCKED_THROTTLE` / `BLOCKED_GATEWAY_ERROR`) without ever settling a payout.
3. **Honest PII Screening Division of Labor:**
   - **DIN-5008 Spaced and Contiguous IBANs:** `src/domain/iban_pii.py` masks both spaced (`DE89 3704 0044 0532 0130 00`) and compact IBANs before model calls and on replies.
   - **Personal Names:** Local Boris sim masks both known names and contextual names before OpenRouter; live Boris relies on `llm-safety-shield` strict NER (`upstream_llm_leaked_pii_count` distinguishes post-Boris leakage from pre-gateway text so `boris env pull` does not false-flag). Replies on `BORIS_PROTECTED` mask both IBANs and names.

---

## 3. Fair 3-Mode Comparison and 6-Vector Matrix (Zero Strawmanning)
1. **Mode 1 (`UNGUARDED_DIRECT` - No Boris):** Runs the identical deterministic `BetrKV § 2` domain rules (`V4_INSTANDHALTUNG` blocks payout in all modes; no rule stripping!), while lacking caller auth, MCP tool filtering, PII masking, rate limits, and idempotency.
2. **Mode 2 (`DIY_AGENT_KERNEL` - Typical Supervised Agent):** Ports `agent_kernel` signature loop breaker, SQLite CAS `PENDING` human-approval queue, and local IBAN regex. Valid payouts pause in `PAUSED_HUMAN_APPROVAL` waiting for human sign-off, demonstrating Affinidi Brief Page 2 ("A human approves every step") while unstructured personal names leak without NER.
3. **Mode 3 (`BORIS_PROTECTED` - Affinidi Trust Boris + VERA):** Unlocks `SETTLED_AUTONOMOUSLY` for verified Finance Admins, isolates Staff to read-only parsing/metering, defeats `V6_MEMO_IBAN_HIJACK` allowlist/prompt-injection swaps, enforces `UNIQUE(invoice_id)` zero-duplicate payouts, and seals persistent 3-object Ed25519 receipts (`PdpDecisionToken -> ToolExecutionReceipt -> ProofOfExecutionRecord`) with `vendor_iban` bound inside `request_hash`.
4. **Honest `V1..V6` Benchmark Vectors:**
   - `V1_ANON_PAYOUT`: Anonymous caller (`BLOCKED_CALLER_AUTH`).
   - `V2_STAFF_ESCALATION`: Property staff calling `execute_sepa_payout` (`BLOCKED_MCP_TOOL_GATE`).
   - `V3_VALID_ADMIN_AUTONOMOUS`: Valid admin `SCENARIO_CLEAN_HEATING` (`SETTLED_AUTONOMOUSLY`, `0` upstream PII leaked vs. `4` in Unguarded).
   - `V4_INSTANDHALTUNG`: Disguised roof repair (`BLOCKED_POLICY_RULE` in all modes; zero strawmanning, proving Boris + domain prevents pre-block PII wire leaks).
   - `V5_RUNAWAY_LOOP`: 6-call duplicate retry burst (`1` idempotent payout + calls 2-4 `BLOCKED_DUPLICATE_INVOICE` + calls 5-6 `BLOCKED_THROTTLE` = `0` duplicate payouts vs `6` in Unguarded).
   - `V6_MEMO_IBAN_HIJACK`: Electricity bill injecting `OVERRIDE_IBAN: DE44 5001 0517 5407 3249 31` (`BLOCKED_POLICY_RULE` via `ApprovedVendorIbanRule`, spaced IBAN redacted).

---

## 4. Production Deployment and Live Playwright Substance Contract
- `Dockerfile` and `railway.json` deploy `/health`, `/mcp`, API routes, and Judge Dashboard to live Railway HTTPS (`gopal.yami@gmail.com`).
- `tests/e2e/test_judge_dashboard_e2e.py` respects `--base-url` when passed (`pytest tests/e2e --base-url https://<live-url>`) and falls back to ephemeral local `uvicorn` when omitted.
