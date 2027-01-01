"""System clock, cryptographic entropy, and hardware probe Protocols."""

from __future__ import annotations

from typing import Protocol

from winshield.core.models import HardwareSnapshot


class ClockPort(Protocol):
    """Monotonic and UTC wall-clock interface for deterministic core logic."""

    def now_monotonic(self) -> float: ...

    def now_epoch(self) -> float: ...

    def now_utc_iso(self) -> str: ...


class EntropyPort(Protocol):
    """CSPRNG and unique identifier provider."""

    def random_bytes(self, num_bytes: int) -> bytes: ...

    def new_id(self) -> str: ...


class HardwareProbePort(Protocol):
    """Live host resource sampler."""

    def snapshot(self) -> HardwareSnapshot: ...
