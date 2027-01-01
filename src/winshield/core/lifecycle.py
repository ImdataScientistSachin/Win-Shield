"""Lifecycle clutter policy engine producing plain-language rationales without auto-deleting."""

from __future__ import annotations

from dataclasses import dataclass

from winshield.core.models import (
    FileRecord,
    LifecycleCandidate,
    ScanOutcome,
    SensitivityLevel,
)
from winshield.ports.system import ClockPort

_INSTALLER_ARCHIVE_EXTS = frozenset({".exe", ".msi", ".msix", ".zip", ".7z", ".rar", ".iso"})
_TEMP_EXTS = frozenset({".tmp", ".bak", ".old"})
_NS_PER_DAY = 86_400 * 1_000_000_000


@dataclass(frozen=True, slots=True)
class LifecycleConfig:
    """Thresholds controlling lifecycle candidate classification."""

    stale_download_days: int = 60
    dormant_large_days: int = 90
    dormant_large_bytes: int = 100 * 1024 * 1024


class LifecycleService:
    """Evaluates indexed files for staleness and bloat with human-readable rationales."""

    def __init__(self, clock: ClockPort, config: LifecycleConfig | None = None) -> None:
        self._clock = clock
        self._cfg = config or LifecycleConfig()

    def find_candidates(self, records: list[FileRecord]) -> tuple[LifecycleCandidate, ...]:
        """Return lifecycle review candidates sorted by reclaimable size descending."""
        now_ns = int(self._clock.now_epoch() * 1_000_000_000)
        candidates: list[LifecycleCandidate] = []
        for rec in records:
            if (
                rec.is_vaulted
                or rec.is_cloud_placeholder
                or rec.scan_outcome != ScanOutcome.OK
                or rec.logical_size_bytes <= 0
            ):
                continue
            age_days = max(0, (now_ns - rec.mtime_ns) // _NS_PER_DAY)
            cand = self._classify_record(rec, age_days)
            if cand is not None:
                candidates.append(cand)

        candidates.sort(key=lambda c: c.allocated_size_bytes, reverse=True)
        return tuple(candidates)

    def _classify_record(self, rec: FileRecord, age_days: int) -> LifecycleCandidate | None:
        is_sensitive = rec.sensitivity_level in {SensitivityLevel.HIGH, SensitivityLevel.CRITICAL}
        in_downloads = "\\downloads\\" in f"\\{rec.path_key}\\"

        if (
            in_downloads
            and rec.ext in _INSTALLER_ARCHIVE_EXTS
            and age_days >= self._cfg.stale_download_days
        ):
            return _make_candidate(
                rec,
                rule_id="STALE_DOWNLOAD_ARCHIVE",
                rationale=(
                    f"Installer/archive in Downloads untouched for {age_days} days "
                    f"(threshold: {self._cfg.stale_download_days} days)."
                ),
                risk_level="high" if is_sensitive else "low",
                age_days=age_days,
            )

        if (
            rec.logical_size_bytes >= self._cfg.dormant_large_bytes
            and age_days >= self._cfg.dormant_large_days
        ):
            size_mb = round(rec.logical_size_bytes / (1024 * 1024), 1)
            return _make_candidate(
                rec,
                rule_id="LARGE_DORMANT_FILE",
                rationale=(
                    f"Large {size_mb} MB file untouched for {age_days} days "
                    f"(threshold: {self._cfg.dormant_large_days} days)."
                ),
                risk_level="high" if is_sensitive else "medium",
                age_days=age_days,
            )

        if (rec.ext in _TEMP_EXTS and age_days >= 7) or (
            rec.ext == ".log" and rec.logical_size_bytes >= 50 * 1024 * 1024
        ):
            return _make_candidate(
                rec,
                rule_id="TEMP_OR_LOG_BLOAT",
                rationale=f"Temporary or oversized log artifact ({age_days} days old).",
                risk_level="high" if is_sensitive else "low",
                age_days=age_days,
            )

        return None


def _make_candidate(
    rec: FileRecord,
    *,
    rule_id: str,
    rationale: str,
    risk_level: str,
    age_days: int,
) -> LifecycleCandidate:
    return LifecycleCandidate(
        path_key=rec.path_key,
        display_path=rec.display_path,
        rule_id=rule_id,
        rationale=rationale,
        risk_level=risk_level,
        logical_size_bytes=rec.logical_size_bytes,
        allocated_size_bytes=rec.allocated_size_bytes,
        age_days=age_days,
    )
