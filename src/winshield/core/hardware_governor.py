"""Hardware-adaptive AI and worker governor with EWMA smoothing and dwell hysteresis."""

from __future__ import annotations

from winshield.core.models import (
    GovernorDecision,
    HardwareSnapshot,
    HardwareTier,
    TierOverride,
)
from winshield.ports.system import HardwareProbePort

_EWMA_ALPHA = 0.30
_DWELL_SECONDS = 300.0
_CPU_DOWNSHIFT_THRESHOLD = 75.0
_CPU_UPSHIFT_THRESHOLD = 60.0


class HardwareGovernor:
    """Pure control-system tier governor preventing rapid oscillation on spiky workloads."""

    def __init__(
        self,
        probe: HardwareProbePort,
        override: TierOverride = TierOverride.AUTO,
    ) -> None:
        self._probe = probe
        self._override = override
        self._ewma_cpu: float | None = None
        self._current_tier: HardwareTier | None = None
        self._last_transition_monotonic: float = 0.0

    @property
    def override(self) -> TierOverride:
        return self._override

    def set_override(self, override: TierOverride) -> None:
        """Apply an explicit user tier override without modifying historical EWMA."""
        self._override = override

    def evaluate(self) -> GovernorDecision:
        """Sample host telemetry and compute active tier, worker cap, and IO throttle."""
        snap = self._probe.snapshot()
        ewma = self._update_ewma(snap.cpu_percent)

        if self._override != TierOverride.AUTO:
            forced = _override_to_tier(self._override)
            self._current_tier = forced
            self._last_transition_monotonic = snap.sampled_at_monotonic
            return _build_decision(forced, ewma, snap, "manual_override", is_override=True)

        desired, reason = _classify_desired_tier(snap, ewma, self._current_tier)
        if self._current_tier is None:
            self._current_tier = desired
            self._last_transition_monotonic = snap.sampled_at_monotonic
            return _build_decision(desired, ewma, snap, reason, is_override=False)

        if desired == self._current_tier:
            return _build_decision(self._current_tier, ewma, snap, reason, is_override=False)

        elapsed = snap.sampled_at_monotonic - self._last_transition_monotonic
        # Emergency protection (battery or low RAM) applies immediately; upgrades obey dwell time.
        is_emergency = _is_emergency_downshift(snap, desired)
        if not is_emergency and elapsed < _DWELL_SECONDS:
            return _build_decision(
                self._current_tier,
                ewma,
                snap,
                f"dwell_hold({self._current_tier.value})",
                is_override=False,
            )

        self._current_tier = desired
        self._last_transition_monotonic = snap.sampled_at_monotonic
        return _build_decision(desired, ewma, snap, reason, is_override=False)

    def _update_ewma(self, cpu_percent: float) -> float:
        clamped = max(0.0, min(100.0, cpu_percent))
        if self._ewma_cpu is None:
            self._ewma_cpu = clamped
        else:
            self._ewma_cpu = (_EWMA_ALPHA * clamped) + ((1.0 - _EWMA_ALPHA) * self._ewma_cpu)
        return round(self._ewma_cpu, 2)


def _override_to_tier(override: TierOverride) -> HardwareTier:
    mapping = {
        TierOverride.TIER_0: HardwareTier.TIER_0_LEXICAL,
        TierOverride.TIER_1: HardwareTier.TIER_1_BALANCED,
        TierOverride.TIER_2: HardwareTier.TIER_2_RICH_LOCAL,
    }
    return mapping[override]


def _is_emergency_downshift(snap: HardwareSnapshot, desired: HardwareTier) -> bool:
    return desired == HardwareTier.TIER_0_LEXICAL and (
        snap.on_battery or snap.available_ram_gb < 1.5
    )


def _classify_desired_tier(
    snap: HardwareSnapshot,
    ewma_cpu: float,
    current: HardwareTier | None,
) -> tuple[HardwareTier, str]:
    if snap.on_battery:
        return HardwareTier.TIER_0_LEXICAL, "battery_power_saver"
    if snap.total_ram_gb < 6.0 or snap.available_ram_gb < 1.5 or snap.physical_cores <= 2:
        return HardwareTier.TIER_0_LEXICAL, "low_memory_or_cores"

    # Schmitt trigger: require CPU to fall below 60% to recover after exceeding 75%.
    cpu_high = ewma_cpu > _CPU_DOWNSHIFT_THRESHOLD or (
        current == HardwareTier.TIER_0_LEXICAL and ewma_cpu > _CPU_UPSHIFT_THRESHOLD
    )
    if cpu_high:
        return HardwareTier.TIER_0_LEXICAL, "high_ewma_cpu_throttle"

    if snap.total_ram_gb >= 16.0 and snap.physical_cores >= 6 and ewma_cpu <= 65.0:
        return HardwareTier.TIER_2_RICH_LOCAL, "high_capacity_ac"

    return HardwareTier.TIER_1_BALANCED, "balanced_ac"


def _build_decision(
    tier: HardwareTier,
    ewma_cpu: float,
    snap: HardwareSnapshot,
    reason: str,
    *,
    is_override: bool,
) -> GovernorDecision:
    if tier == HardwareTier.TIER_0_LEXICAL:
        workers = 1
        io_yield_ms = 5
    elif tier == HardwareTier.TIER_1_BALANCED:
        workers = 2
        io_yield_ms = 1
    else:
        workers = max(2, min(4, snap.physical_cores // 2))
        io_yield_ms = 0

    return GovernorDecision(
        tier=tier,
        ewma_cpu_percent=ewma_cpu,
        worker_count=workers,
        io_yield_ms=io_yield_ms,
        reason=reason,
        is_override=is_override,
        snapshot=snap,
    )
