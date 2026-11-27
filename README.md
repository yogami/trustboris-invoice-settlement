# TrustBoris Commercial Property Invoice Settlement Agent

Commercial real-estate utility and maintenance invoice settlement agent built for the **Affinidi Trust Boris** hackathon track, pairing Boris gateway controls with **VERA (`draft-berlinai-vera-01`)** Ed25519 + SHA-256 chain-of-custody receipts and an honest 3-mode comparison runner (`Unguarded` vs. `DIY In-Process Middleware` vs. `Affinidi Trust Boris`).

## Subproject Isolation & Governance

- Living ATDD contract: [trustboris_settlement.spec.md](specs/trustboris_settlement.spec.md)
- Clean Architecture layers: `src.api -> src.infrastructure -> src.application -> src.ports -> src.domain`
- AST & quality gates: `ruff`, `mypy --strict`, `xenon` (A-grade), `import-linter`, `scripts/craftsmanship_gate.py`, and `pytest --cov-branch --cov-fail-under=85`.
