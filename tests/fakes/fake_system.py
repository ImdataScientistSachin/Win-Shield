"""Fake Clock, Entropy, and HardwareProbe implementations."""

from __future__ import annotations

from winshield.core.models import HardwareSnapshot


class FakeClock:
    def __init__(self, start_monotonic: float = 100.0, start_epoch: float = 1700000000.0) -> None:
        self.monotonic = start_monotonic
        self.epoch = start_epoch

    def advance(self, seconds: float) -> None:
        self.monotonic += seconds
        self.epoch += seconds

    def now_monotonic(self) -> float:
        return self.monotonic

    def now_epoch(self) -> float:
        return self.epoch

    def now_utc_iso(self) -> str:
        return f"2026-12-11T00:00:{int(self.epoch) % 60:02d}+00:00"


class FakeEntropy:
    def __init__(self) -> None:
        self._counter = 0

    def random_bytes(self, num_bytes: int) -> bytes:
        self._counter += 1
        seed = f"fake-entropy-{self._counter:06d}".encode("ascii")
        repeated = (seed * ((num_bytes // len(seed)) + 1))[:num_bytes]
        return repeated

    def new_id(self) -> str:
        self._counter += 1
        return f"id-{self._counter:08d}"


class FakeHardwareProbe:
    def __init__(self, snapshot: HardwareSnapshot) -> None:
        self._snapshot = snapshot

    def set_snapshot(self, snapshot: HardwareSnapshot) -> None:
        self._snapshot = snapshot

    def snapshot(self) -> HardwareSnapshot:
        return self._snapshot
