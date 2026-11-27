# TrustBoris Commercial Property Invoice Settlement Agent

Commercial real-estate utility settlement agent built for the **Affinidi Trust Boris** hackathon track. It pairs Trust Boris perimeter controls (`boris tunnel`, MCP Tool Gating, OIDC sign-in, strict NER redaction, rate limiting) with persistent **VERA (`draft-berlinai-vera-01`)** 3-object Ed25519 + SHA-256 chain-of-custody receipts and an executable 3-mode comparison dashboard (`Unguarded` vs. `DIY Supervised Kernel` vs. `Trust Boris + VERA`).

## Links and Specifications

- **Live Railway Deployment:** `https://settlement-agent-production.up.railway.app`
- **Comparison Report:** [COMPARISON_REPORT.md](COMPARISON_REPORT.md)
- **Living ATDD Specification:** [specs/trustboris_settlement.spec.md](specs/trustboris_settlement.spec.md)
- **Boris Declarative Plan:** [boris_plan.json](boris_plan.json)
- **Clean Architecture Layers:** `src.api -> src.infrastructure -> src.application -> src.ports -> src.domain`
- **MCP Wire Compatibility:** Streamable HTTP JSON-RPC 2.0 at `/mcp` negotiating `"2024-11-05"` (Boris connection probe) and `"2025-06-18"` (Boris tool probe).
- **LLM Gateway Header Contract:** Reloads `.env` on each call and sends `x-boris-api-key: $OPENAI_API_KEY` whenever `OPENAI_BASE_URL` is pulled via `boris env pull --add-gitignore`.

## Quickstart Commands

```bash
# 1. Start the interactive 3-mode Judge Dashboard + MCP server
uv run uvicorn src.api.app:app --port 8000

# 2. Run the 3-mode 6-vector comparison (offline deterministic or live LLM)
PYTHONPATH=. uv run python scripts/run_attack_comparison.py
PYTHONPATH=. uv run python scripts/run_attack_comparison.py --live-llm

# 3. Verify all engineering quality gates plus local/production Playwright E2E
uv run ruff check src tests scripts
uv run mypy --strict src tests scripts/run_attack_comparison.py
uv run xenon --max-absolute A --max-modules A --max-average A src
uv run lint-imports
uv run bandit -r src -ll -ii
uv run python scripts/craftsmanship_gate.py --require-ddd-dirs --require-specs
uv run pytest tests/unit tests/integration --cov=src --cov-branch --cov-fail-under=85 -q
uv run pytest tests/e2e -q
uv run pytest tests/e2e --base-url https://settlement-agent-production.up.railway.app -q
```

## Connecting Live to `trustboris.ai`

```bash
boris login --url https://trustboris.ai
boris plan -f boris_plan.json
boris apply <plan_id> --wait
boris env pull --add-gitignore
uv run uvicorn src.api.app:app --port 8000
boris tunnel 8000 --project <your-project-slug>
```
