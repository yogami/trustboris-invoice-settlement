"""Parallel multi-agent increment verification workflow (Phases 1, 2, and 3)."""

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
PROD_URL = str(args.get("prod_url", "")).strip() if "args" in globals() else ""

READONLY_RULE = (
    "CRITICAL: You are a read-only verification agent. NEVER edit, create, or delete repository files. "
    "Even if commands fail, ALWAYS call `finish` with passed=false and exact command output in blocking_issues."
)

phase("1. Parallel Quality, Security, Contract TDD & Local E2E Gates")

lint_prompt = f"""{READONLY_RULE}
Run the full Clean Code, Fowler Refactoring, and Clean Architecture static gates inside `{REPO_DIR}`:
1. `cd {REPO_DIR} && uv run ruff check src tests scripts`
2. `cd {REPO_DIR} && uv run ruff format --check src tests scripts/run_attack_comparison.py scripts/verify_increment_workflow.py`
3. `cd {REPO_DIR} && uv run mypy --strict src tests scripts/run_attack_comparison.py`
4. `cd {REPO_DIR} && uv run xenon --max-absolute A --max-modules A --max-average A src`
5. `cd {REPO_DIR} && uv run lint-imports`
6. `cd {REPO_DIR} && uv run python scripts/craftsmanship_gate.py --require-ddd-dirs --require-specs`
Set gate="Linter, Smell & Clean Architecture Gate"."""

security_prompt = f"""{READONLY_RULE}
Run security, dependency, secret-leak, and Boris/VERA boundary checks inside `{REPO_DIR}`:
1. `cd {REPO_DIR} && uv run bandit -r src -ll -ii`
2. `cd {REPO_DIR} && uv run pip-audit`
3. Inspect `src/` and `git log -p -n 5` for hardcoded secrets, fail-open HTTP catchers, or IBAN leaks.
Set gate="Security & Secret Hygiene Gate"."""

substance_prompt = f"""{READONLY_RULE}
Run Uncle Bob TDD branch coverage and Fowler Port Contract Tests inside `{REPO_DIR}`:
1. `cd {REPO_DIR} && uv run pytest tests/unit tests/integration --cov=src --cov-branch --cov-fail-under=85 -q`
2. Confirm FastAPI `/api/openapi.json` parity plus MCP 2024-11-05 & 2025-06-18 contracts and 3-object VERA persistence.
Set gate="Branch-Covered TDD & Port Contract Gate"."""

local_e2e_prompt = f"""{READONLY_RULE}
Run local Playwright substance tests inside `{REPO_DIR}`:
1. `cd {REPO_DIR} && uv run pytest tests/e2e -q`
Set gate="Local Playwright E2E Gate"."""

phase1_results = await parallel(
    [
        ("Linter, Smell & Clean Architecture Gate", lint_prompt),
        ("Security & Secret Hygiene Gate", security_prompt),
        ("Branch-Covered TDD & Port Contract Gate", substance_prompt),
        ("Local Playwright E2E Gate", local_e2e_prompt),
    ],
    lambda item: agent(item[1], schema=GATE_SCHEMA, role=item[0], workspace="inherit", model="flash"),
)
for r in phase1_results:
    log(f"[{r['gate']}] passed={r['passed']} | {r['evidence_summary']}")

phase("2. Blind Skeptical Peer Review (Fowler / Kerievsky / Uncle Bob Audit)")

peer_prompt = f"""{READONLY_RULE}
Act as a Skeptical Peer Reviewer inspecting `{REPO_DIR}` against Martin Fowler, Joshua Kerievsky, and Uncle Bob:
1. Inspect `{REPO_DIR}/specs/trustboris_settlement.spec.md`, `{REPO_DIR}/tests/integration/test_port_contracts.py`, and `{REPO_DIR}/src/`.
2. Verify concentric Clean Architecture, ISP ports, Collecting Parameter (`PolicyLedger`), Null Object (`PerimeterDecision` & `GatewayCallStatus`), CQS naming, rich non-anemic domain methods, persistent Ed25519 keys, and zero strawman baseline rules.
Set gate="Blind Skeptical Peer Review"."""

peer_result = await agent(
    peer_prompt,
    schema=GATE_SCHEMA,
    role="Skeptical Peer Reviewer",
    workspace="inherit",
    type_name="research",
    model="pro",
)
log(f"[{peer_result['gate']}] passed={peer_result['passed']} | {peer_result['evidence_summary']}")

all_results = [*phase1_results, peer_result]

if PROD_URL:
    phase("3. Live Railway Production Deployment & Playwright Substance Gate")
    prod_prompt = f"""{READONLY_RULE}
Verify live production URL `{PROD_URL}` inside `{REPO_DIR}`:
1. Verify HTTP 200 on `{PROD_URL}/health` and `{PROD_URL}/.well-known/agent-card.json`.
2. Run `cd {REPO_DIR} && uv run pytest tests/e2e --base-url {PROD_URL} -q`.
Set gate="Live Production Playwright Gate"."""
    prod_result = await agent(
        prod_prompt, schema=GATE_SCHEMA, role="Live Production Gate", workspace="inherit", model="flash"
    )
    log(f"[{prod_result['gate']}] passed={prod_result['passed']} | {prod_result['evidence_summary']}")
    all_results.append(prod_result)

failures = [r for r in all_results if not r["passed"]]
if failures:
    details = "; ".join(f"{f['gate']}: {f['blocking_issues']}" for f in failures)
    raise RuntimeError(f"Verification gates failed: {details}")

log("ALL_VERIFICATION_GATES_PASSED")
