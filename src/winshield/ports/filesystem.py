"""Filesystem, path-policy, Recycle Bin probe, and quarantine Protocols owned by core/."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Protocol

from winshield.core.models import FileIdentity, ScanOutcome


@dataclass(frozen=True, slots=True)
class NormalizedPath:
    """Canonicalized Windows path with NTFS case-folded uniqueness key and extended prefix."""

    display_path: str
    path_key: str
    extended_path: str
    drive_root: str


@dataclass(frozen=True, slots=True)
class InspectedEntry:
    """Metadata-only inspection result for a single filesystem entry (zero hydration)."""

    norm_path: NormalizedPath
    name: str
    ext: str
    is_dir: bool
    is_symlink_or_junction: bool
    is_cloud_placeholder: bool
    identity: FileIdentity
    logical_size_bytes: int
    allocated_size_bytes: int
    mtime_ns: int
    ctime_ns: int
    outcome: ScanOutcome


@dataclass(frozen=True, slots=True)
class RecycleCapability:
    """Result of pre-flight Recycle Bin capability and quota verification."""

    is_recyclable: bool
    reason: str
    free_quota_bytes: int


class PathPolicyPort(Protocol):
    """Canonicalizes paths and enforces self-exclusion and system-path boundaries."""

    def normalize(self, raw_path: str) -> NormalizedPath: ...

    def is_excluded(self, norm: NormalizedPath) -> tuple[bool, str | None]: ...

    def is_system_protected(self, norm: NormalizedPath) -> bool: ...


class FileSystemPort(Protocol):
    """Metadata inspection, bounded reads, and hashing boundary."""

    def exists(self, norm: NormalizedPath) -> bool: ...

    def inspect_entry(self, norm: NormalizedPath) -> InspectedEntry: ...

    def iter_dir_entries(self, norm_dir: NormalizedPath) -> Iterator[NormalizedPath]: ...

    def read_head_tail(
        self, norm: NormalizedPath, chunk_bytes: int = 4096
    ) -> tuple[bytes, bytes]: ...

    def partial_hash_blake3(self, norm: NormalizedPath, chunk_bytes: int = 4096) -> str: ...

    def stream_blake3_and_sha256(self, norm: NormalizedPath) -> tuple[str, str]: ...

    def stream_blake3(self, norm: NormalizedPath) -> str: ...

    def read_text_bounded(self, norm: NormalizedPath, max_bytes: int) -> str: ...

    def atomic_unlink(self, norm: NormalizedPath) -> None: ...


class RecycleProbePort(Protocol):
    """Fail-closed Recycle Bin safety probe and executor."""

    def check_capability(self, norm: NormalizedPath, file_size_bytes: int) -> RecycleCapability: ...

    def send_to_recycle_bin(self, norm: NormalizedPath) -> None: ...


class QuarantineStorePort(Protocol):
    """Per-volume reversible quarantine move and restore operations."""

    def prepare_destination(
        self,
        source: NormalizedPath,
        action_id: str,
        preferred_root: NormalizedPath | None = None,
    ) -> NormalizedPath: ...

    def move_to_quarantine(
        self,
        source: NormalizedPath,
        action_id: str,
        preferred_root: NormalizedPath | None = None,
    ) -> NormalizedPath: ...

    def restore_from_quarantine(
        self, quarantined: NormalizedPath, destination: NormalizedPath
    ) -> None: ...

    def purge_from_quarantine(self, quarantined: NormalizedPath) -> int: ...
