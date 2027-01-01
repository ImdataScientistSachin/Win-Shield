"""Multi-stage duplicate detector with NTFS hard-link deduplication and hash caching."""

from __future__ import annotations

import threading
from collections import defaultdict
from collections.abc import Callable
from dataclasses import replace

from winshield.core.models import (
    DuplicateCandidate,
    DuplicateGroup,
    FileRecord,
    ScanOutcome,
)
from winshield.ports.filesystem import FileSystemPort, PathPolicyPort
from winshield.ports.storage import IndexRepoPort


class DedupeService:
    """Identifies byte-identical duplicates via (volume, file_id) -> size -> partial -> BLAKE3."""

    def __init__(
        self,
        policy: PathPolicyPort,
        fs: FileSystemPort,
        index_repo: IndexRepoPort,
    ) -> None:
        self._policy = policy
        self._fs = fs
        self._index = index_repo

    def find_duplicates(
        self,
        *,
        cancel_event: threading.Event | None = None,
        on_progress: Callable[[int, int, str], None] | None = None,
    ) -> tuple[DuplicateGroup, ...]:
        """Run multi-stage deduplication over indexed files without modifying disk.

        ``on_progress(done, total, message)`` is called once per same-size candidate bucket,
        which is the unit of real hashing work, so a UI can show a true percentage.
        """
        records = self._index.list_all_files()
        unique_inodes = _collapse_hard_links(records)

        by_size: dict[int, list[FileRecord]] = defaultdict(list)
        for rec in unique_inodes:
            if rec.logical_size_bytes > 0:
                by_size[rec.logical_size_bytes].append(rec)

        candidate_buckets = [(size, b) for size, b in by_size.items() if len(b) >= 2]
        total_buckets = len(candidate_buckets)
        groups: list[DuplicateGroup] = []
        for done, (size_bytes, size_bucket) in enumerate(candidate_buckets):
            if cancel_event and cancel_event.is_set():
                break
            if on_progress is not None:
                on_progress(
                    done,
                    total_buckets,
                    f"Hashing {len(size_bucket)} same-size files ({size_bytes} B each)",
                )
            partial_buckets = self._group_by_partial_hash(size_bucket, cancel_event)
            for p_bucket in partial_buckets.values():
                if len(p_bucket) < 2:
                    continue
                full_buckets = self._group_by_full_hash(p_bucket, cancel_event)
                for content_hash, matches in full_buckets.items():
                    if len(matches) >= 2:
                        groups.append(_build_duplicate_group(content_hash, size_bytes, matches))

        groups.sort(key=lambda g: g.reclaimable_bytes, reverse=True)
        return tuple(groups)

    def _group_by_partial_hash(
        self,
        bucket: list[FileRecord],
        cancel_event: threading.Event | None,
    ) -> dict[str, list[FileRecord]]:
        by_partial: dict[str, list[FileRecord]] = defaultdict(list)
        for rec in bucket:
            if cancel_event and cancel_event.is_set():
                break
            norm = self._policy.normalize(rec.display_path)
            entry = self._fs.inspect_entry(norm)
            if (
                entry.outcome != ScanOutcome.OK
                or entry.is_dir
                or entry.is_cloud_placeholder
                or entry.is_symlink_or_junction
                or entry.logical_size_bytes != rec.logical_size_bytes
            ):
                continue
            unchanged = entry.mtime_ns == rec.mtime_ns
            p_hash = rec.partial_hash if unchanged else None
            if p_hash is None:
                try:
                    p_hash = self._fs.partial_hash_blake3(norm)
                except OSError:
                    continue
                if unchanged:
                    self._index.update_hashes(rec.path_key, p_hash, None, None)
            if not unchanged:
                rec = replace(
                    rec,
                    mtime_ns=entry.mtime_ns,
                    partial_hash=p_hash,
                    full_hash_blake3=None,
                    full_hash_sha256=None,
                )
            by_partial[p_hash].append(rec)
        return by_partial

    def _group_by_full_hash(
        self,
        bucket: list[FileRecord],
        cancel_event: threading.Event | None,
    ) -> dict[str, list[FileRecord]]:
        by_full: dict[str, list[FileRecord]] = defaultdict(list)
        for rec in bucket:
            if cancel_event and cancel_event.is_set():
                break
            f_hash = rec.full_hash_blake3
            if f_hash is None:
                norm = self._policy.normalize(rec.display_path)
                try:
                    f_hash, sha_hash = self._fs.stream_blake3_and_sha256(norm)
                except OSError:
                    continue
                self._index.update_hashes(rec.path_key, rec.partial_hash, f_hash, sha_hash)
            by_full[f_hash].append(rec)
        return by_full


def _collapse_hard_links(records: list[FileRecord]) -> list[FileRecord]:
    """Collapse hard links sharing (volume_serial, file_id); deleting one reclaims zero bytes."""
    seen_inodes: set[tuple[str, str]] = set()
    unique: list[FileRecord] = []
    for rec in records:
        if rec.is_vaulted or rec.is_cloud_placeholder or rec.scan_outcome != ScanOutcome.OK:
            continue
        inode_key = (rec.volume_serial, rec.file_id)
        if inode_key in seen_inodes:
            continue
        seen_inodes.add(inode_key)
        unique.append(rec)
    return unique


def _build_duplicate_group(
    content_hash: str,
    size_bytes: int,
    matches: list[FileRecord],
) -> DuplicateGroup:
    ordered = sorted(
        matches,
        key=lambda r: (
            1 if "\\downloads\\" in f"\\{r.path_key}\\" else 0,
            r.path_key.count("\\"),
            -r.mtime_ns,
            r.path_key,
        ),
    )
    candidates: list[DuplicateCandidate] = []
    for idx, rec in enumerate(ordered):
        keep = idx == 0
        reason = "Recommended keep (primary location / newest)" if keep else "Duplicate copy"
        candidates.append(
            DuplicateCandidate(
                path_key=rec.path_key,
                display_path=rec.display_path,
                volume_serial=rec.volume_serial,
                file_id=rec.file_id,
                logical_size_bytes=rec.logical_size_bytes,
                allocated_size_bytes=rec.allocated_size_bytes,
                mtime_ns=rec.mtime_ns,
                is_vaulted=rec.is_vaulted,
                recommended_keep=keep,
                keep_reason=reason,
            )
        )
    return DuplicateGroup(
        content_hash_blake3=content_hash,
        logical_size_bytes=size_bytes,
        reclaimable_bytes=size_bytes * (len(ordered) - 1),
        candidates=tuple(candidates),
    )
