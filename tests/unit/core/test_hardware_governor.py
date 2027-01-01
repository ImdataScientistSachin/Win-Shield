"""Unit tests for pure HardwareGovernor EWMA, Schmitt trigger, and dwell hysteresis."""

from __future__ import annotations

from winshield.core.hardware_governor import HardwareGovernor
from winshield.core.models import HardwareSnapshot, HardwareTier, TierOverride


class StubProbe:
    def __init__(self, snapshots: list[HardwareSnapshot]) -> None:
        self._snapshots = list(snapshots)
        self._idx = 0

    def push(self, snap: HardwareSnapshot) -> None:
        self._snapshots.append(snap)

    def snapshot(self) -> HardwareSnapshot:
        snap = self._snapshots[min(self._idx, len(self._snapshots) - 1)]
        self._idx += 1
        return snap


def _snap(
    *,
    total_ram_gb: float = 8.0,
    available_ram_gb: float = 4.0,
    physical_cores: int = 4,
    cpu_percent: float = 20.0,
    on_battery: bool = False,
    t: float = 100.0,
) -> HardwareSnapshot:
    return HardwareSnapshot(
        total_ram_gb=total_ram_gb,
        available_ram_gb=available_ram_gb,
        physical_cores=physical_cores,
        logical_cores=physical_cores * 2,
        cpu_percent=cpu_percent,
        on_battery=on_battery,
        process_rss_mb=52.0,
        sampled_at_monotonic=t,
    )


def test_tier_selection_across_hardware_profiles() -> None:
    low_probe = StubProbe([_snap(total_ram_gb=4.0, physical_cores=2)])
    assert HardwareGovernor(low_probe).evaluate().tier == HardwareTier.TIER_0_LEXICAL

    mid_probe = StubProbe([_snap(total_ram_gb=8.0, physical_cores=4, cpu_percent=25.0)])
    d_mid = HardwareGovernor(mid_probe).evaluate()
    assert d_mid.tier == HardwareTier.TIER_1_BALANCED
    assert d_mid.worker_count == 2

    high_probe = StubProbe([_snap(total_ram_gb=32.0, physical_cores=8, cpu_percent=15.0)])
    d_high = HardwareGovernor(high_probe).evaluate()
    assert d_high.tier == HardwareTier.TIER_2_RICH_LOCAL
    assert d_high.worker_count == 4


def test_ewma_and_dwell_prevent_cpu_spike_oscillation() -> None:
    probe = StubProbe(
        [
            _snap(total_ram_gb=16.0, physical_cores=8, cpu_percent=20.0, t=100.0),
            # Single spike to 95%: EWMA = 0.3*95 + 0.7*20 = 42.5 -> stays TIER_2
            _snap(total_ram_gb=16.0, physical_cores=8, cpu_percent=95.0, t=110.0),
            # Sustained 95% spikes push EWMA > 75%, held by dwell until t >= 400
            _snap(total_ram_gb=16.0, physical_cores=8, cpu_percent=98.0, t=120.0),
            _snap(total_ram_gb=16.0, physical_cores=8, cpu_percent=98.0, t=130.0),
            _snap(total_ram_gb=16.0, physical_cores=8, cpu_percent=98.0, t=140.0),
            _snap(total_ram_gb=16.0, physical_cores=8, cpu_percent=98.0, t=450.0),
        ]
    )
    gov = HardwareGovernor(probe)
    assert gov.evaluate().tier == HardwareTier.TIER_2_RICH_LOCAL
    assert gov.evaluate().tier == HardwareTier.TIER_2_RICH_LOCAL
    gov.evaluate()
    gov.evaluate()
    d_held = gov.evaluate()
    assert d_held.tier == HardwareTier.TIER_2_RICH_LOCAL
    assert "dwell_hold" in d_held.reason

    d_throttled = gov.evaluate()
    assert d_throttled.tier == HardwareTier.TIER_0_LEXICAL
    assert d_throttled.worker_count == 1


def test_battery_emergency_downshift_is_immediate() -> None:
    probe = StubProbe(
        [
            _snap(total_ram_gb=16.0, physical_cores=6, cpu_percent=10.0, on_battery=False, t=100.0),
            _snap(total_ram_gb=16.0, physical_cores=6, cpu_percent=10.0, on_battery=True, t=105.0),
        ]
    )
    gov = HardwareGovernor(probe)
    assert gov.evaluate().tier == HardwareTier.TIER_2_RICH_LOCAL
    d_bat = gov.evaluate()
    assert d_bat.tier == HardwareTier.TIER_0_LEXICAL
    assert d_bat.reason == "battery_power_saver"


def test_manual_override_takes_precedence() -> None:
    probe = StubProbe([_snap(total_ram_gb=4.0, physical_cores=2, on_battery=True)])
    gov = HardwareGovernor(probe, override=TierOverride.TIER_1)
    assert gov.override == TierOverride.TIER_1
    decision = gov.evaluate()
    assert decision.tier == HardwareTier.TIER_1_BALANCED
    assert decision.is_override is True

    gov.set_override(TierOverride.TIER_0)
    assert gov.evaluate().tier == HardwareTier.TIER_0_LEXICAL
