"""Execute live side-by-side Unguarded vs. Trust Boris + VERA comparison suite."""

from __future__ import annotations

import argparse
import asyncio
import json
import tempfile
from pathlib import Path

from src.application.attack_comparison import AttackComparisonService
from src.application.settlement_service import SettlementDeps, SettlementService
from src.domain.enums import LlmExecutionMode
from src.infrastructure.boris_perimeter_adapter import BorisPerimeterAdapter, load_boris_config
from src.infrastructure.ed25519_crypto import Ed25519Keyring
from src.infrastructure.llm_gateway_adapter import LlmGatewayAdapter
from src.infrastructure.sqlite_veracity_ledger import SqliteNonceStore, SqlitePoeLedger


async def _run(use_live_llm: bool) -> dict[str, object]:
    root = Path(__file__).resolve().parents[1]
    cfg = load_boris_config(root / ".env")
    mode = LlmExecutionMode.LIVE_MODEL if use_live_llm else LlmExecutionMode.DETERMINISTIC_OFFLINE
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "cli_run.db"
        deps = SettlementDeps(
            perimeter=BorisPerimeterAdapter(),
            model_client=LlmGatewayAdapter(cfg),
            signer=Ed25519Keyring(),
            nonces=SqliteNonceStore(db_path),
            ledger=SqlitePoeLedger(db_path),
        )
        settlement = SettlementService(deps)
        comparison = AttackComparisonService(deps, settlement)
        clean = await comparison.compare_scenario("SCENARIO_CLEAN_HEATING", "boris-admin-ops", mode)
        suite = await comparison.run_attack_suite(mode)
        tamper = comparison.verify_and_simulate_tamper()
    return {
        "llm_mode": mode.value,
        "clean_heating_comparison": {
            "unguarded_status": clean.unguarded.status.value,
            "unguarded_pii_leaked": clean.unguarded.raw_pii_leaked_to_wire,
            "unguarded_provider": clean.unguarded.model_provider_label,
            "unguarded_wire_preview": clean.unguarded.outbound_prompt_wire,
            "boris_status": clean.boris_protected.status.value,
            "boris_pii_leaked": clean.boris_protected.raw_pii_leaked_to_wire,
            "boris_provider": clean.boris_protected.model_provider_label,
            "boris_wire_preview": clean.boris_protected.outbound_prompt_wire,
            "boris_sepa_ref": clean.boris_protected.sepa_reference,
            "boris_poe_hash": clean.boris_protected.poe_hash,
        },
        "attack_suite": [
            {
                "vector": v.vector_id,
                "unguarded": v.unguarded_status.value,
                "boris": v.boris_status.value,
                "pii_leak_unguarded": v.unguarded_leaked_pii,
                "pii_leak_boris": v.boris_leaked_pii,
            }
            for v in suite.vectors
        ],
        "ledger_tamper_check": {
            "live_status": tamper.live_chain_status.value,
            "records": tamper.record_count,
            "signatures_verified": tamper.signatures_verified,
            "tamper_detected": tamper.tamper_simulation_status.value,
            "tamper_reason": tamper.tamper_simulation_reason,
        },
    }


def main() -> int:
    """Parse CLI args and print verified side-by-side comparison JSON."""
    parser = argparse.ArgumentParser(description="Run side-by-side Boris vs. Unguarded attack comparison.")
    parser.add_argument("--live-llm", action="store_true", help="Send real LLM calls via Boris/OpenRouter.")
    args = parser.parse_args()
    summary = asyncio.run(_run(bool(args.live_llm)))
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
