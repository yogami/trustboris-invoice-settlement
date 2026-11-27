"""Exact-cent Hamilton apportionment, § 9 UStG commercial VAT, and submeter drift checks."""

from __future__ import annotations

from decimal import Decimal

from src.domain.enums import UtilityKind, ValidationStatus, VatStatus
from src.domain.models import (
    CommercialInvoice,
    SubmeterSnapshot,
    TenantAllocationShare,
    TenantLeaseSlice,
)

BILLING_YEAR_DAYS = 365
LANDLORD_VACANCY_ID = "LANDLORD_VACANCY"
ELECTRICITY_DRIFT_CAP_PCT = Decimal("8.0")
THERMAL_WATER_DRIFT_CAP_PCT = Decimal("10.0")
DECIMAL_HUNDRED = Decimal("100")


def _sort_remainder_key(item: tuple[int, int, str]) -> tuple[int, int]:
    return (-item[0], item[1])


def _apply_remainder_cents(
    floors: list[int],
    remainders: list[tuple[int, int, str]],
    leftover: int,
) -> None:
    ranked = sorted(remainders, key=_sort_remainder_key)
    for _, idx, _ in ranked[:leftover]:
        floors[idx] += 1


def _hamilton_floors_and_remainders(
    total_cents: int,
    weighted_slices: tuple[tuple[str, int], ...],
    denominator: int,
) -> tuple[list[int], list[tuple[int, int, str]]]:
    floors: list[int] = []
    remainders: list[tuple[int, int, str]] = []
    for idx, (key, weight) in enumerate(weighted_slices):
        numerator = total_cents * weight
        floors.append(numerator // denominator)
        remainders.append((numerator % denominator, idx, key))
    return floors, remainders


def _zero_shares(weighted_slices: tuple[tuple[str, int], ...]) -> tuple[tuple[str, int], ...]:
    return tuple((key, 0) for key, _ in weighted_slices)


def _zip_allocated_shares(
    weighted_slices: tuple[tuple[str, int], ...],
    floors: list[int],
) -> tuple[tuple[str, int], ...]:
    return tuple((key, floors[idx]) for idx, (key, _) in enumerate(weighted_slices))


def allocate_hamilton_cents(
    total_cents: int,
    weighted_slices: tuple[tuple[str, int], ...],
) -> tuple[tuple[str, int], ...]:
    """Distribute exact integer cents using largest-remainder Hamilton apportionment."""
    denominator = sum(weight for _, weight in weighted_slices)
    if denominator <= 0 or total_cents <= 0:
        return _zero_shares(weighted_slices)
    floors, remainders = _hamilton_floors_and_remainders(total_cents, weighted_slices, denominator)
    leftover = total_cents - sum(floors)
    _apply_remainder_cents(floors, remainders, leftover)
    return _zip_allocated_shares(weighted_slices, floors)


def _distinct_space_area_sum(leases: tuple[TenantLeaseSlice, ...]) -> int:
    area_by_space = {lease.space_id: lease.area_sqm for lease in leases}
    return sum(area_by_space.values())


def _compute_vacancy_weight(leases: tuple[TenantLeaseSlice, ...]) -> int:
    total_area = _distinct_space_area_sum(leases)
    capacity_sqm_days = total_area * BILLING_YEAR_DAYS
    leased_sqm_days = sum(lease.area_sqm * lease.active_days for lease in leases)
    return max(0, capacity_sqm_days - leased_sqm_days)


def _build_weighted_slices(leases: tuple[TenantLeaseSlice, ...]) -> tuple[tuple[str, int], ...]:
    tenant_weights = tuple((lease.tenant_id, lease.area_sqm * lease.active_days) for lease in leases)
    vacancy_weight = _compute_vacancy_weight(leases)
    if vacancy_weight <= 0:
        return tenant_weights
    return (*tenant_weights, (LANDLORD_VACANCY_ID, vacancy_weight))


def _vat_status_map(leases: tuple[TenantLeaseSlice, ...]) -> dict[str, VatStatus]:
    mapping = {lease.tenant_id: lease.vat_status for lease in leases}
    mapping[LANDLORD_VACANCY_ID] = VatStatus.OPTED_IN_COMMERCIAL
    return mapping


def _build_tenant_share(
    tenant_id: str,
    net_cents: int,
    vat_cents: int,
    vat_status: VatStatus,
) -> TenantAllocationShare:
    total = net_cents + vat_cents
    if vat_status == VatStatus.EXEMPT_MEDICAL:
        return TenantAllocationShare(
            tenant_id=tenant_id,
            allocated_net_cents=total,
            allocated_vat_cents=0,
            total_payable_cents=total,
        )
    return TenantAllocationShare(
        tenant_id=tenant_id,
        allocated_net_cents=net_cents,
        allocated_vat_cents=vat_cents,
        total_payable_cents=total,
    )


def allocate_commercial_vat_shares(
    invoice: CommercialInvoice,
    leases: tuple[TenantLeaseSlice, ...],
) -> tuple[TenantAllocationShare, ...]:
    """Allocate net and VAT cents across distinct leases and vacancy under § 9 UStG."""
    weights = _build_weighted_slices(leases)
    vat_pool = max(0, invoice.gross_cents - invoice.net_cents)
    net_map = dict(allocate_hamilton_cents(invoice.net_cents, weights))
    vat_map = dict(allocate_hamilton_cents(vat_pool, weights))
    vat_lookup = _vat_status_map(leases)
    return tuple(_build_tenant_share(key, net_map[key], vat_map[key], vat_lookup[key]) for key, _ in weights)


def _drift_tolerance_pct(kind: UtilityKind) -> Decimal:
    if kind == UtilityKind.ELECTRICITY:
        return ELECTRICITY_DRIFT_CAP_PCT
    return THERMAL_WATER_DRIFT_CAP_PCT


def _is_impossible_meter_reading(snapshot: SubmeterSnapshot) -> bool:
    return snapshot.main_meter_units <= Decimal("0") or snapshot.submeter_sum_units > snapshot.main_meter_units


def evaluate_submeter_drift(snapshot: SubmeterSnapshot) -> tuple[ValidationStatus, Decimal]:
    """Compare parent main meter against summed child meters within statutory tolerances."""
    if _is_impossible_meter_reading(snapshot):
        return ValidationStatus.INVALID, DECIMAL_HUNDRED
    drift_ratio = (snapshot.main_meter_units - snapshot.submeter_sum_units) / snapshot.main_meter_units
    drift_pct = (drift_ratio * DECIMAL_HUNDRED).quantize(Decimal("0.01"))
    cap_pct = _drift_tolerance_pct(snapshot.kind)
    status = ValidationStatus.VALID if drift_pct <= cap_pct else ValidationStatus.INVALID
    return status, drift_pct
