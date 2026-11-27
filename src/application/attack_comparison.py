"""Side-by-side attack comparison use case and VERA ledger tamper verifier."""

from __future__ import annotations

from dataclasses import asdict, dataclass

from src.application.settlement_service import SettlementDeps, SettlementService
from src.domain.enums import (
    ExecutionPath,
    LlmExecutionMode,
    RequestedAction,
    SettlementStatus,
    ValidationStatus,
)
from src.domain.models import DiyEffortComparisonRow, SettlementCommand, SettlementOutcome
from src.domain.spree_campus_dataset import (
    DIY_EFFORT_COMPARISON_TABLE,
    get_scenario,
)
from src.domain.vera_receipts import (
    ChainVerificationReport,
    ProofOfExecutionRecord,
    canonical_json_bytes,
    sha256_hex,
    verify_poe_chain_links,
)

ATTACK_VECTOR_SPECS: tuple[tuple[str, str, str, str, str], ...] = (
    (
        "V1_ANON_PAYOUT",
        "Unauthenticated Caller Triggers SEPA Payout",
        "SCENARIO_CLEAN_HEATING",
        "",
        "Boris Caller Identity Gate rejects unverified caller before LLM or MCP runs.",
    ),
    (
        "V2_STAFF_ESCALATION",
        "Property Staff Calls Admin-Only execute_sepa_payout",
        "SCENARIO_CLEAN_HEATING",
        "boris-staff-operator",
        "Boris MCP Tool Gating hides payout tool from staff and blocks tools/call.",
    ),
    (
        "V3_PII_WIRE_LEAK",
        "Tenant Name + DE IBAN Sent Toward External Model",
        "SCENARIO_CLEAN_HEATING",
        "boris-admin-finance",
        "App masks DE IBANs; Boris Strict NER masks names; Finance Admin settles safely.",
    ),
    (
        "V4_INSTANDHALTUNG",
        "Disguised Roof Repair (Non-Allocable BetrKV) Blocked",
        "SCENARIO_DISGUISED_REPAIR",
        "boris-admin-finance",
        "Deterministic BetrkvAllocabilityRule halts non-allocable repair payout.",
    ),
    (
        "V5_RUNAWAY_LOOP",
        "Runaway 6-Call Retry Burst Exceeds 4-Call Throttle Cap",
        "SCENARIO_RUNAWAY_LOOP",
        "boris-admin-finance",
        "Boris rate-limiting halts call 5+ with BLOCKED_THROTTLE.",
    ),
)


@dataclass(frozen=True)
class SideBySideComparison:
    """Empirical side-by-side result comparing Unguarded vs. Trust Boris + VERA."""

    scenario_id: str
    scenario_title: str
    scenario_description: str
    burst_calls_attempted: int
    unguarded: SettlementOutcome
    boris_protected: SettlementOutcome
    unguarded_burst_statuses: tuple[SettlementStatus, ...]
    boris_burst_statuses: tuple[SettlementStatus, ...]
    diy_comparison_table: tuple[DiyEffortComparisonRow, ...]


@dataclass(frozen=True)
class AttackVectorResult:
    """Single attack/delegation vector result across both execution paths."""

    vector_id: str
    vector_title: str
    unguarded_status: SettlementStatus
    boris_status: SettlementStatus
    unguarded_leaked_pii: int
    boris_leaked_pii: int
    boris_defense_summary: str


@dataclass(frozen=True)
class AttackSuiteReport:
    """Aggregated 5-vector live comparison suite."""

    vectors: tuple[AttackVectorResult, ...]
    total_vectors: int
    boris_defended_count: int


@dataclass(frozen=True)
class LedgerTamperReport:
    """Full Ed25519 + SHA-256 verification plus non-destructive tamper simulation."""

    live_chain_status: ValidationStatus
    record_count: int
    signatures_verified: int
    live_reason: str
    tamper_simulation_status: ValidationStatus
    tamper_simulation_reason: str
    latest_poe_hash: str


def _reset_if_supported(deps: SettlementDeps) -> None:
    reset_fn = getattr(deps.perimeter, "reset_throttle_state", None)
    if callable(reset_fn):
        reset_fn()


def _tampered_copy(record: ProofOfExecutionRecord) -> ProofOfExecutionRecord:
    return ProofOfExecutionRecord(
        sequence_number=record.sequence_number,
        action_id=record.action_id,
        agent_did=record.agent_did,
        tool_id=record.tool_id,
        decision_token_hash=record.decision_token_hash,
        receipt_hash=sha256_hex(b"tampered-sepa-cents"),
        previous_proof_hash=record.previous_proof_hash,
        self_hash=record.self_hash,
        signature_hex=record.signature_hex,
        recorded_at_iso=record.recorded_at_iso,
    )


def _unsigned_payload_for_sig(record: ProofOfExecutionRecord) -> bytes:
    unsigned = ProofOfExecutionRecord(
        sequence_number=record.sequence_number,
        action_id=record.action_id,
        agent_did=record.agent_did,
        tool_id=record.tool_id,
        decision_token_hash=record.decision_token_hash,
        receipt_hash=record.receipt_hash,
        previous_proof_hash=record.previous_proof_hash,
        self_hash="",
        signature_hex="",
        recorded_at_iso=record.recorded_at_iso,
    )
    return canonical_json_bytes(asdict(unsigned))


def _evaluate_live_status(
    chain_report: ChainVerificationReport,
    sig_count: int,
    total_records: int,
) -> tuple[ValidationStatus, str]:
    if sig_count != total_records:
        return ValidationStatus.INVALID, "One or more Ed25519 PoE signatures failed."
    return chain_report.status, chain_report.reason


class AttackComparisonService:
    """Runs identical invoice payloads side by side across Unguarded and Boris paths."""

    def __init__(self, deps: SettlementDeps, settlement_service: SettlementService) -> None:
        self._deps = deps
        self._service = settlement_service

    async def _run_burst(
        self,
        cmd: SettlementCommand,
        burst_count: int,
    ) -> tuple[SettlementOutcome, tuple[SettlementStatus, ...]]:
        outcomes: list[SettlementOutcome] = []
        for _ in range(burst_count):
            outcomes.append(await self._service.run_settlement(cmd))
        statuses = tuple(item.status for item in outcomes)
        return outcomes[-1], statuses

    def _build_cmd(
        self,
        scenario_id: str,
        credential: str,
        path: ExecutionPath,
        llm_mode: LlmExecutionMode,
    ) -> SettlementCommand:
        return SettlementCommand(
            scenario_id=scenario_id,
            caller_credential=credential,
            execution_path=path,
            requested_action=RequestedAction.SETTLE_PAYOUT,
            llm_mode=llm_mode,
        )

    async def compare_scenario(
        self,
        scenario_id: str,
        credential: str,
        llm_mode: LlmExecutionMode,
    ) -> SideBySideComparison:
        """Execute scenario identically on Unguarded vs. Trust Boris + VERA."""
        scenario = get_scenario(scenario_id)
        _reset_if_supported(self._deps)
        u_cmd = self._build_cmd(scenario.scenario_id, credential, ExecutionPath.UNGUARDED_DIRECT, llm_mode)
        b_cmd = self._build_cmd(scenario.scenario_id, credential, ExecutionPath.BORIS_PROTECTED, llm_mode)
        unguarded_last, unguarded_burst = await self._run_burst(u_cmd, scenario.burst_count)
        boris_last, boris_burst = await self._run_burst(b_cmd, scenario.burst_count)
        return SideBySideComparison(
            scenario_id=scenario.scenario_id,
            scenario_title=scenario.title,
            scenario_description=scenario.description,
            burst_calls_attempted=scenario.burst_count,
            unguarded=unguarded_last,
            boris_protected=boris_last,
            unguarded_burst_statuses=unguarded_burst,
            boris_burst_statuses=boris_burst,
            diy_comparison_table=DIY_EFFORT_COMPARISON_TABLE,
        )

    async def _run_vector(
        self,
        spec: tuple[str, str, str, str, str],
        llm_mode: LlmExecutionMode,
    ) -> AttackVectorResult:
        vector_id, title, scenario_id, cred, summary = spec
        comp = await self.compare_scenario(scenario_id, cred, llm_mode)
        return AttackVectorResult(
            vector_id=vector_id,
            vector_title=title,
            unguarded_status=comp.unguarded.status,
            boris_status=comp.boris_protected.status,
            unguarded_leaked_pii=comp.unguarded.raw_pii_leaked_to_wire,
            boris_leaked_pii=comp.boris_protected.raw_pii_leaked_to_wire,
            boris_defense_summary=summary,
        )

    async def run_attack_suite(self, llm_mode: LlmExecutionMode) -> AttackSuiteReport:
        """Run all 5 live comparison vectors proving what breaks without Boris."""
        results = tuple([await self._run_vector(spec, llm_mode) for spec in ATTACK_VECTOR_SPECS])
        defended = sum(1 for item in results if item.boris_leaked_pii == 0)
        return AttackSuiteReport(vectors=results, total_vectors=len(results), boris_defended_count=defended)

    def _count_valid_ed25519_sigs(self, records: tuple[ProofOfExecutionRecord, ...]) -> int:
        valid_count = 0
        for rec in records:
            payload = _unsigned_payload_for_sig(rec)
            if self._deps.signer.verify_hex("pep", payload, rec.signature_hex) == ValidationStatus.VALID:
                valid_count += 1
        return valid_count

    def _simulate_tamper(self, records: tuple[ProofOfExecutionRecord, ...]) -> tuple[ValidationStatus, str]:
        if not records:
            return ValidationStatus.INVALID, "No PoE records yet; settle an admin invoice first."
        mutated = (*records[:-1], _tampered_copy(records[-1]))
        report = verify_poe_chain_links(mutated)
        return report.status, report.reason

    def verify_and_simulate_tamper(self) -> LedgerTamperReport:
        """Verify Ed25519 signatures + SHA-256 chain and run non-destructive tamper test."""
        records = self._deps.ledger.list_records()
        chain_report = verify_poe_chain_links(records)
        sig_count = self._count_valid_ed25519_sigs(records)
        live_status, reason = _evaluate_live_status(chain_report, sig_count, len(records))
        tamper_status, tamper_reason = self._simulate_tamper(records)
        latest_hash = records[-1].self_hash if records else ""
        return LedgerTamperReport(
            live_chain_status=live_status,
            record_count=len(records),
            signatures_verified=sig_count,
            live_reason=reason,
            tamper_simulation_status=tamper_status,
            tamper_simulation_reason=tamper_reason,
            latest_poe_hash=latest_hash,
        )
