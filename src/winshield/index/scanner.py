"""Resumable, cycle-safe incremental filesystem scanner."""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, field

from winshield.core.models import FileRecord, ScanOutcome
from winshield.index.text_extractor import extract_safe_metadata
from winshield.ports.filesystem import (
    FileSystemPort,
    InspectedEntry,
    NormalizedPath,
    PathPolicyPort,
)
from winshield.ports.storage import IndexRepoPort
from winshield.ports.system import ClockPort


@dataclass(frozen=True, slots=True)
class ScanProgress:
    files_seen: int
    files_updated: int
    files_skipped_unchanged: int
    cloud_placeholders: int
    errors: int
    current_path: str = ""
    roots_done: int = 0
    roots_total: int = 0


# Progress callbacks fire at most this often so a fast local scan does not flood the job lock.
_PROGRESS_MIN_INTERVAL_SECONDS = 0.12


def _progress_from_counters(
    counters: list[int],
    *,
    current_path: str = "",
    roots_done: int = 0,
    roots_total: int = 0,
) -> ScanProgress:
    seen, updated, skipped, cloud, errors = counters
    return ScanProgress(
        files_seen=seen,
        files_updated=updated,
        files_skipped_unchanged=skipped,
        cloud_placeholders=cloud,
        errors=errors,
        current_path=current_path,
        roots_done=roots_done,
        roots_total=roots_total,
    )


@dataclass(frozen=True, slots=True)
class ScanOptions:
    max_extract_bytes: int = 262_144
    scan_content: bool = True
    batch_size: int = 500
    resume_from_checkpoint: bool = True


@dataclass(slots=True)
class _ScanRunState:
    root: NormalizedPath
    checkpoint: str | None
    options: ScanOptions
    visited_dirs: set[tuple[str, str]]
    existing_by_key: dict[str, FileRecord]
    cancel_event: threading.Event | None
    on_progress: Callable[[ScanProgress], None] | None
    roots_done: int = 0
    roots_total: int = 0
    last_report_monotonic: float = -1.0
    seen_keys: set[str] = field(default_factory=set)
    batch: list[FileRecord] = field(default_factory=list)
    counters: list[int] = field(default_factory=lambda: [0, 0, 0, 0, 0])


class IncrementalScanner:
    """Walks user-selected roots incrementally with cycle protection and checkpoints."""

    def __init__(
        self,
        policy: PathPolicyPort,
        fs: FileSystemPort,
        index_repo: IndexRepoPort,
        clock: ClockPort,
    ) -> None:
        self._policy = policy
        self._fs = fs
        self._index = index_repo
        self._clock = clock

    def scan_roots(
        self,
        roots: list[NormalizedPath],
        options: ScanOptions,
        *,
        cancel_event: threading.Event | None = None,
        on_progress: Callable[[ScanProgress], None] | None = None,
    ) -> ScanProgress:
        """Scan each available root incrementally and persist batched metadata."""
        totals = [0, 0, 0, 0, 0]
        visited_dirs: set[tuple[str, str]] = set()
        existing_by_key = {rec.path_key: rec for rec in self._index.list_all_files()}

        for root_idx, root in enumerate(roots):
            if cancel_event and cancel_event.is_set():
                break
            excluded, _ = self._policy.is_excluded(root)
            if excluded or not self._fs.exists(root):
                continue
            checkpoint = (
                self._index.get_checkpoint(root.path_key)
                if options.resume_from_checkpoint
                else None
            )
            state = _ScanRunState(
                root=root,
                checkpoint=checkpoint,
                options=options,
                visited_dirs=visited_dirs,
                existing_by_key=existing_by_key,
                cancel_event=cancel_event,
                on_progress=on_progress,
                roots_done=root_idx,
                roots_total=len(roots),
            )
            self._report(state, root.display_path, force=True)
            self._walk_dir(root, state)
            if state.batch:
                self._flush_batch(root, state.batch)
            if not (cancel_event and cancel_event.is_set()):
                self._index.clear_checkpoint(root.path_key)
                if checkpoint is None:
                    self._prune_missing_under_root(root, state.seen_keys, existing_by_key)
            for idx in range(5):
                totals[idx] += state.counters[idx]

        return _progress_from_counters(totals, roots_done=len(roots), roots_total=len(roots))

    def _report(self, state: _ScanRunState, current_path: str, *, force: bool = False) -> None:
        """Emit a throttled live-progress callback including the folder being walked."""
        if state.on_progress is None:
            return
        now = self._clock.now_monotonic()
        if not force and (now - state.last_report_monotonic) < _PROGRESS_MIN_INTERVAL_SECONDS:
            return
        state.last_report_monotonic = now
        state.on_progress(
            _progress_from_counters(
                state.counters,
                current_path=current_path,
                roots_done=state.roots_done,
                roots_total=state.roots_total,
            )
        )

    def _prune_missing_under_root(
        self,
        root: NormalizedPath,
        seen_keys: set[str],
        existing_by_key: dict[str, FileRecord],
    ) -> None:
        prefix = root.path_key.rstrip("\\") + "\\"
        stale = [
            key
            for key, rec in existing_by_key.items()
            if not rec.is_vaulted
            and key not in seen_keys
            and (key == root.path_key or key.startswith(prefix))
        ]
        for stale_key in stale:
            self._index.delete_file_record(stale_key)
            existing_by_key.pop(stale_key, None)

    def _walk_dir(self, current_dir: NormalizedPath, state: _ScanRunState) -> None:
        dir_entry = self._fs.inspect_entry(current_dir)
        if dir_entry.outcome != ScanOutcome.OK or dir_entry.is_symlink_or_junction:
            return
        dir_key = (dir_entry.identity.volume_serial, dir_entry.identity.file_id)
        if dir_key in state.visited_dirs:
            return
        state.visited_dirs.add(dir_key)
        self._report(state, current_dir.display_path)

        try:
            children = sorted(self._fs.iter_dir_entries(current_dir), key=lambda p: p.path_key)
        except OSError:
            state.counters[4] += 1
            return

        for child in children:
            if state.cancel_event and state.cancel_event.is_set():
                return
            excluded, _ = self._policy.is_excluded(child)
            if excluded:
                continue
            entry = self._fs.inspect_entry(child)
            if entry.is_dir:
                self._walk_dir(child, state)
                continue
            if entry.is_symlink_or_junction:
                continue
            state.seen_keys.add(child.path_key)
            if state.checkpoint and child.path_key <= state.checkpoint:
                continue
            self._process_file(entry, state)
            if len(state.batch) >= state.options.batch_size:
                self._flush_batch(state.root, state.batch)
            self._report(state, current_dir.display_path)

    def index_single_file(
        self,
        norm: NormalizedPath,
        options: ScanOptions | None = None,
    ) -> FileRecord | None:
        """Inspect and index a single file immediately (watcher, undo, or unvault)."""
        excluded, _ = self._policy.is_excluded(norm)
        if excluded:
            return None
        entry = self._fs.inspect_entry(norm)
        if entry.outcome == ScanOutcome.NOT_FOUND or entry.is_dir or entry.is_symlink_or_junction:
            self._index.delete_file_record(norm.path_key)
            return None
        opts = options or ScanOptions()
        existing = self._index.get_file(norm.path_key)
        record = self._build_record(entry, existing, opts)
        self._index.upsert_files_batch([record])
        return record

    def _process_file(self, entry: InspectedEntry, state: _ScanRunState) -> None:
        state.counters[0] += 1
        if entry.is_cloud_placeholder:
            state.counters[3] += 1
        elif entry.outcome != ScanOutcome.OK:
            state.counters[4] += 1

        existing = state.existing_by_key.get(entry.norm_path.path_key)
        if (
            existing is not None
            and not existing.is_vaulted
            and existing.logical_size_bytes == entry.logical_size_bytes
            and existing.mtime_ns == entry.mtime_ns
            and existing.scan_outcome == entry.outcome
        ):
            state.counters[2] += 1
            return

        rec = self._build_record(entry, existing, state.options)
        state.existing_by_key[rec.path_key] = rec
        state.batch.append(rec)
        state.counters[1] += 1

    def _build_record(
        self,
        entry: InspectedEntry,
        existing: FileRecord | None,
        options: ScanOptions,
    ) -> FileRecord:
        extracted = extract_safe_metadata(
            self._fs,
            entry,
            max_extract_bytes=options.max_extract_bytes,
            scan_content=options.scan_content,
        )
        return FileRecord(
            path_key=entry.norm_path.path_key,
            display_path=entry.norm_path.display_path,
            volume_serial=entry.identity.volume_serial,
            file_id=entry.identity.file_id,
            nlink=entry.identity.nlink,
            name=entry.name,
            ext=entry.ext,
            logical_size_bytes=entry.logical_size_bytes,
            allocated_size_bytes=entry.allocated_size_bytes,
            mtime_ns=entry.mtime_ns,
            ctime_ns=entry.ctime_ns,
            scan_outcome=entry.outcome,
            is_cloud_placeholder=entry.is_cloud_placeholder,
            sensitivity_level=extracted.sensitivity_level,
            sensitivity_tags=extracted.sensitivity_tags,
            is_vaulted=existing.is_vaulted if existing else False,
            last_indexed_at_utc=self._clock.now_utc_iso(),
            redacted_snippet=extracted.redacted_snippet,
        )

    def _flush_batch(self, root: NormalizedPath, batch: list[FileRecord]) -> None:
        last_key = batch[-1].path_key
        self._index.upsert_files_batch(batch)
        self._index.save_checkpoint(root.path_key, last_key, self._clock.now_utc_iso())
        batch.clear()
