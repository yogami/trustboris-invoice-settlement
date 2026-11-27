"""Parallel multi-agent increment verification workflow for TrustBoris invoice settlement."""

GATE_SCHEMA = {
    "type": "object",
    "properties": {
        "gate": {"type": "string"},
        "passed": {"type": "boolean"},
        "commands_run": {"type": "array", "items": {"type": "string"}},
        "blocking_issues": {"type": "array", "items": {"type": "string"}},
        "evidence_summary": {"type": "string"},
    },
    "required": ["gate", "passed", "commands_run", "blocking_issues", "evidence_summary"],
}

REPO_DIR = "/Users/yamijala/gitprojects/agentichackathon/affinidi"

READONLY_RULE = (
    "CRITICAL: You are a read-only verification agent. NEVER edit, create, or delete repository files. "
    "Even if commands fail, ALWAYS call `finish` with passed=false and exact command output in blocking_issues."
)

phase("1. Parallel Quality, Security, Contract TDD & Local E2E Gates")

lint_prompt = f"""{READONLY_RULE}
Run the full Clean Code, Fowler Refactoring, and Clean Architecture static gates inside `{REPO_DIR}`:
1. `cd {REPO_DIR} && uv run ruff check src tests scripts`
2. `cd {REPO_DIR} && uv run ruff format --check src tests scripts`
3. `cd {REPO_DIR} && uv run mypy --strict src tests`
4. `cd {REPO_DIR} && uv run xenon --max-absolute A --max-modules A --max-average A src`
5. `cd {REPO_DIR} && uv run lint-imports`
6. `cd {REPO_DIR} && uv run python scripts/craftsmanship_gate.py --require-ddd-dirs --require-specs`
Report every failure verbatim in blocking_issues. Set gate="Linter, Smell & Clean Architecture Gate"."""

security_prompt = f"""{READONLY_RULE}
Run security, dependency, secret-leak, and Boris/VERA boundary checks inside `{REPO_DIR}`:
1. `cd {REPO_DIR} && uv run bandit -r src -ll -ii`
2. `cd {REPO_DIR} && uv run pip-audit`
3. Check `cd {REPO_DIR} && git diff` and `src/` for hardcoded API keys, raw IBANs in VERA receipts, or missing `x-boris-api-key` routing.
Set gate="Security & Secret Hygiene Gate"."""

substance_prompt = f"""{READONLY_RULE}
Run Uncle Bob TDD branch coverage, Fowler Port Contract Tests, and OpenAPI parity checks inside `{REPO_DIR}`:
1. `cd {REPO_DIR} && uv run pytest tests/unit tests/integration --cov=src --cov-branch --cov-fail-under=85 -q`
2. Inspect `src/api/app.py` and `src/infrastructure/mcp_jsonrpc_router.py` to verify FastAPI `/api/openapi.json` and `/api/docs` parity plus MCP 2024-11-05 & 2025-06-18 contracts.
Set gate="Branch-Covered TDD & Port Contract Gate"."""

local_e2e_prompt = f"""{READONLY_RULE}
Run Playwright substance tests inside `{REPO_DIR}`:
1. `cd {REPO_DIR} && uv run pytest tests/e2e -q`
Report pass/fail and exact test output. Set gate="Local Playwright E2E Gate"."""

phase1_results = await parallel(
    [
        ("Linter, Smell & Clean Architecture Gate", lint_prompt),
        ("Security & Secret Hygiene Gate", security_prompt),
        ("Branch-Covered TDD & Port Contract Gate", substance_prompt),
        ("Local Playwright E2E Gate", local_e2e_prompt),
    ],
    lambda item: agent(
        item[1],
        schema=GATE_SCHEMA,
        role=item[0],
        workspace="inherit",
        model="flash",
    ),
)

for r in phase1_results:
    log(f"[{r['gate']}] passed={r['passed']} | {r['evidence_summary']}")

phase("2. Blind Skeptical Peer Review (Fowler / Kerievsky / Uncle Bob Audit)")

peer_prompt = f"""{READONLY_RULE}
Act as a Skeptical Peer Reviewer inspecting `{REPO_DIR}` against Martin Fowler, Joshua Kerievsky, and Uncle Bob:
1. Inspect `{REPO_DIR}/specs/trustboris_settlement.spec.md`, run `cd {REPO_DIR} && git log -n 6 --oneline`, and inspect `{REPO_DIR}/src/`.
2. Verify concentric Clean Architecture, ISP ports, composable BetrKV rules, VERA nonce/hash binding, and honest side-by-side comparison without strawman tricks.
Set gate="Blind Skeptical Peer Review"."""

peer_result = await agent(
    peer_prompt,
    schema=GATE_SCHEMA,
    role="Skeptical Peer Reviewer",
    workspace="inherit",
    model="flash",
)
log(f"[{peer_result['gate']}] passed={peer_result['passed']} | {peer_result['evidence_summary']}")

all_results = [*phase1_results, peer_result]
failures = [r for r in all_results if not r["passed"]]
if failures:
    details = "; ".join(f"{f['gate']}: {f['blocking_issues']}" for f in failures)
    raise RuntimeError(f"Verification gates failed: {details}")

log("ALL_VERIFICATION_GATES_PASSED")
