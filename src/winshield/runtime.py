"""Composition root wiring all Win-Shield hexagonal services, stores, and adapters."""

from __future__ import annotations

import contextlib
import os
import threading
from pathlib import Path

from winshield.config import WinShieldSettings
from winshield.core.cleanup import CleanupDeps, CleanupService
from winshield.core.dedupe import DedupeService
from winshield.core.errors import PathPolicyError, WinShieldError
from winshield.core.hardware_governor import HardwareGovernor
from winshield.core.jobs import JobContext, JobManager
from winshield.core.lifecycle import LifecycleConfig, LifecycleService
from winshield.core.models import DuplicateGroup, JobKind, JobSnapshot, LifecycleCandidate
from winshield.core.search import SearchService
from winshield.core.vault_service import VaultDeps, VaultService
from winshield.index.exclusions import sync_policy_exclusions
from winshield.index.scanner import IncrementalScanner, ScanOptions, ScanProgress
from winshield.platform.fs_browser import LocalDirectoryBrowser
from winshield.platform.paths import WindowsPathPolicy
from winshield.platform.quarantine import WindowsQuarantineStore
from winshield.platform.recycle_probe import WindowsRecycleProbe
from winshield.platform.watcher import WatchEvent, WindowsFolderWatcher
from winshield.platform.win32_fs import (
    PsutilHardwareProbe,
    SystemClock,
    SystemEntropy,
    WindowsFileSystem,
)
from winshield.ports.security import BiometricSidecarPort
from winshield.security.aead import AesGcmVaultCrypto
from winshield.security.argon2_kdf import Argon2KdfAdapter
from winshield.security.dpapi_win32 import WindowsDpapiAdapter
from winshield.security.veriface_client import VeriFaceSidecarClient
from winshield.store.index_db import SqliteIndexStore
from winshield.store.vault_db import SqliteVaultStore


class WinShieldRuntime:
    """Owns live Win-Shield stores, services, job pool, watcher, and reconciliation."""

    def __init__(
        self,
        settings: WinShieldSettings,
        *,
        biometric_sidecar: BiometricSidecarPort | None = None,
        enable_watcher: bool = False,
    ) -> None:
        self.settings = settings
        os.makedirs(settings.data_dir, exist_ok=True)
        self.clock = SystemClock()
        self.entropy = SystemEntropy()
        self.probe = PsutilHardwareProbe()
        self.governor = HardwareGovernor(self.probe, override=settings.tier_override)
        self.policy = WindowsPathPolicy(settings.data_dir)
        self.fs = WindowsFileSystem(self.policy)
        self.fs_browser = LocalDirectoryBrowser(self.policy)
        self.quarantine = WindowsQuarantineStore(self.policy, fallback_root=settings.data_dir)
        self.recycle_probe = WindowsRecycleProbe()

        self.index_db = SqliteIndexStore(settings.data_dir / "index.db")
        sync_policy_exclusions(self.policy, self.index_db)
        opened_vault: SqliteVaultStore | None = None
        try:
            opened_vault = SqliteVaultStore(settings.data_dir / "vault.db")
            self.vault_db = opened_vault
            self._init_services(settings, biometric_sidecar)
            self.jobs = JobManager(self.clock, self.entropy, max_workers=4)
            self._results_lock = threading.Lock()
            self._last_dedupe: tuple[DuplicateGroup, ...] = ()
            self._last_lifecycle: tuple[LifecycleCandidate, ...] = ()
            self._watcher: WindowsFolderWatcher | None = None
            self._reconcile_stop = threading.Event()
            self._reconcile_thread: threading.Thread | None = None

            for root in settings.watched_roots:
                norm = self.policy.normalize(str(root))
                if not self.policy.is_excluded(norm)[0]:
                    self.index_db.add_root(
                        norm.path_key, norm.display_path, self.clock.now_utc_iso()
                    )

            self.cleanup_service.reconcile_on_startup()
            if enable_watcher:
                self._start_watcher()
        except BaseException:
            if opened_vault is not None:
                opened_vault.close()
            self.index_db.close()
            raise

    def _init_services(
        self,
        settings: WinShieldSettings,
        biometric_sidecar: BiometricSidecarPort | None,
    ) -> None:
        self.scanner = IncrementalScanner(self.policy, self.fs, self.index_db, self.clock)
        self.search_service = SearchService(self.index_db)
        self.dedupe_service = DedupeService(self.policy, self.fs, self.index_db)
        self.lifecycle_service = LifecycleService(
            self.clock,
            LifecycleConfig(
                stale_download_days=settings.stale_download_days,
                dormant_large_days=settings.dormant_large_days,
                dormant_large_bytes=settings.dormant_large_bytes,
            ),
        )
        self.cleanup_service = CleanupService(
            CleanupDeps(
                policy=self.policy,
                fs=self.fs,
                quarantine=self.quarantine,
                recycle_probe=self.recycle_probe,
                index_repo=self.index_db,
                journal_repo=self.index_db,
                clock=self.clock,
                entropy=self.entropy,
            )
        )
        self.vault_service = VaultService(
            VaultDeps(
                policy=self.policy,
                fs=self.fs,
                index_repo=self.index_db,
                vault_repo=self.vault_db,
                audit_repo=self.vault_db,
                kdf=Argon2KdfAdapter(),
                dpapi=WindowsDpapiAdapter(),
                crypto=AesGcmVaultCrypto(max_file_bytes=settings.max_vault_file_bytes),
                clock=self.clock,
                entropy=self.entropy,
                vault_dir_path=str(settings.data_dir / "vault"),
                lease_ttl_seconds=settings.lease_ttl_seconds,
                max_vault_file_bytes=settings.max_vault_file_bytes,
            )
        )
        self._owned_sidecar: VeriFaceSidecarClient | None = None
        if biometric_sidecar is None:
            self._owned_sidecar = VeriFaceSidecarClient(settings.veriface_url, self.clock)
            self.sidecar: BiometricSidecarPort = self._owned_sidecar
        else:
            self.sidecar = biometric_sidecar

    def _start_watcher(self) -> None:
        watcher = WindowsFolderWatcher(self.policy, self._handle_watch_event)
        for _key, display in self.index_db.list_roots():
            norm = self.policy.normalize(display)
            if self.fs.exists(norm):
                watcher.watch_root(norm)
        watcher.start()
        self._watcher = watcher
        self._reconcile_thread = threading.Thread(
            target=self._reconcile_loop, name="ws-reconcile", daemon=True
        )
        self._reconcile_thread.start()

    def _handle_watch_event(self, ev: WatchEvent) -> None:
        with contextlib.suppress(WinShieldError, OSError):
            if ev.event_type == "deleted":
                self.index_db.delete_file_record(ev.path.path_key)
                self.prune_cached_hygiene({ev.path.path_key})
            elif ev.event_type == "moved":
                self.index_db.delete_file_record(ev.path.path_key)
                self.prune_cached_hygiene({ev.path.path_key})
                if ev.dest_path is not None:
                    self.reindex_path(ev.dest_path.display_path)
            elif ev.event_type in {"created", "modified"}:
                self.reindex_path(ev.path.display_path)

    def _reconcile_loop(self) -> None:
        interval = float(self.settings.reconcile_interval_seconds)
        poll_step = min(5.0, interval)
        last_full = self.clock.now_monotonic()
        while not self._reconcile_stop.wait(timeout=poll_step):
            watcher = self._watcher
            if watcher is not None:
                dirty = watcher.consume_dirty_roots()
                if dirty:
                    self._rescan_raw_roots(dirty)
            if (self.clock.now_monotonic() - last_full) >= interval:
                self._rescan_raw_roots([d for _k, d in self.index_db.list_roots()])
                last_full = self.clock.now_monotonic()

    def _rescan_raw_roots(self, raw_roots: list[str]) -> None:
        with contextlib.suppress(WinShieldError, OSError):
            norms = [self.policy.normalize(r) for r in raw_roots]
            self.scanner.scan_roots(
                norms,
                ScanOptions(
                    max_extract_bytes=self.settings.max_extract_bytes,
                    resume_from_checkpoint=False,
                ),
                cancel_event=self._reconcile_stop,
            )

    def add_root(self, raw_path: str) -> tuple[str, str]:
        norm = self.policy.normalize(raw_path)
        if self.policy.is_system_protected(norm):
            raise PathPolicyError(
                code="PATH_SYSTEM_PROTECTED",
                message=f"Folder '{norm.display_path}' is protected and cannot be watched.",
                remediation="Select a user or project folder outside OS and Win-Shield stores.",
            )
        is_excl, excl_reason = self.policy.is_excluded(norm)
        if is_excl:
            raise PathPolicyError(
                code="PATH_EXCLUDED_BY_POLICY",
                message=f"Folder '{norm.display_path}' is excluded ({excl_reason}).",
                remediation="Add the parent workspace folder instead of a cache or VCS folder.",
            )
        if not self.fs.exists(norm):
            raise PathPolicyError(
                code="ROOT_NOT_FOUND",
                message=f"Watched folder '{norm.display_path}' does not exist.",
                remediation="Select an existing local folder.",
            )
        entry = self.fs.inspect_entry(norm)
        if entry.is_symlink_or_junction:
            raise PathPolicyError(
                code="ROOT_REPARSE_POINT_REFUSED",
                message=f"Folder '{norm.display_path}' is a symbolic link or junction.",
                remediation="Watch the real target directory directly instead of a link/junction.",
            )
        if not entry.is_dir:
            raise PathPolicyError(
                code="ROOT_NOT_DIRECTORY",
                message=f"Path '{norm.display_path}' is a file, not a folder.",
                remediation="Select a directory rather than an individual file.",
            )
        real_norm = None
        with contextlib.suppress(OSError, PathPolicyError):
            real_norm = self.policy.normalize(os.path.realpath(norm.display_path))
        if real_norm is not None and self.policy.is_system_protected(real_norm):
            raise PathPolicyError(
                code="PATH_SYSTEM_PROTECTED",
                message=f"Folder '{norm.display_path}' resolves into a protected location.",
                remediation="Select a user or project folder outside OS and Win-Shield stores.",
            )
        self.index_db.add_root(norm.path_key, norm.display_path, self.clock.now_utc_iso())
        if self._watcher is not None:
            self._watcher.watch_root(norm)
        return norm.path_key, norm.display_path

    def remove_root(self, raw_path: str) -> str:
        norm = self.policy.normalize(raw_path)
        self.index_db.remove_root(norm.path_key)
        self.index_db.clear_checkpoint(norm.path_key)
        if self._watcher is not None:
            self._watcher.unwatch_root(norm.path_key)
        remaining_prefixes = tuple(k.rstrip("\\") + "\\" for k, _ in self.index_db.list_roots())
        removed_prefix = norm.path_key.rstrip("\\") + "\\"
        purged: set[str] = set()
        for rec in self.index_db.list_all_files():
            if rec.is_vaulted:
                continue
            in_removed = rec.path_key == norm.path_key or rec.path_key.startswith(removed_prefix)
            if in_removed and not rec.path_key.startswith(remaining_prefixes):
                self.index_db.delete_file_record(rec.path_key)
                purged.add(rec.path_key)
        self.prune_cached_hygiene(purged)
        return norm.path_key

    def reindex_path(self, raw_path: str) -> None:
        norm = self.policy.normalize(raw_path)
        self.scanner.index_single_file(
            norm, ScanOptions(max_extract_bytes=self.settings.max_extract_bytes)
        )

    def prune_cached_hygiene(self, removed_keys: set[str]) -> None:
        if not removed_keys:
            return
        with self._results_lock:
            kept_groups: list[DuplicateGroup] = []
            for grp in self._last_dedupe:
                rem = tuple(c for c in grp.candidates if c.path_key not in removed_keys)
                if len(rem) >= 2:
                    kept_groups.append(
                        DuplicateGroup(
                            content_hash_blake3=grp.content_hash_blake3,
                            logical_size_bytes=grp.logical_size_bytes,
                            reclaimable_bytes=grp.logical_size_bytes * (len(rem) - 1),
                            candidates=rem,
                        )
                    )
            self._last_dedupe = tuple(kept_groups)
            self._last_lifecycle = tuple(
                c for c in self._last_lifecycle if c.path_key not in removed_keys
            )

    def submit_job(self, kind: JobKind) -> JobSnapshot:
        if kind == JobKind.INDEX_SCAN:
            return self.jobs.submit(kind, self._run_index_scan)
        if kind == JobKind.DEDUPE_SCAN:
            return self.jobs.submit(kind, self._run_dedupe_scan)
        return self.jobs.submit(kind, self._run_lifecycle_scan)

    def get_last_dedupe(self) -> tuple[DuplicateGroup, ...]:
        with self._results_lock:
            return self._last_dedupe

    def get_last_lifecycle(self) -> tuple[LifecycleCandidate, ...]:
        with self._results_lock:
            return self._last_lifecycle

    def _run_index_scan(self, ctx: JobContext) -> dict[str, int | float | str | bool]:
        roots = [self.policy.normalize(d) for _k, d in self.index_db.list_roots()]
        if not roots:
            raise PathPolicyError(
                code="NO_WATCHED_ROOTS",
                message="No watched folders are configured, so there is nothing to scan.",
                remediation="Browse for a folder or type a path, then add it before scanning.",
            )
        started = self.clock.now_monotonic()
        ctx.report_progress(0, 0, f"Starting scan of {len(roots)} watched folder(s) @ ")

        def _on_progress(p: ScanProgress) -> None:
            # Message layout is parsed by the UI: counters first, current folder after ' @ '.
            ctx.report_progress(
                p.files_seen,
                0,
                f"{p.files_seen} files · {p.files_updated} new/changed · "
                f"{p.files_skipped_unchanged} unchanged · {p.errors} errors · "
                f"root {min(p.roots_done + 1, p.roots_total)}/{p.roots_total} @ {p.current_path}",
            )

        prog = self.scanner.scan_roots(
            roots,
            ScanOptions(max_extract_bytes=self.settings.max_extract_bytes),
            cancel_event=ctx.cancel_event,
            on_progress=_on_progress,
        )
        return {
            "files_seen": prog.files_seen,
            "files_updated": prog.files_updated,
            "files_skipped_unchanged": prog.files_skipped_unchanged,
            "cloud_placeholders": prog.cloud_placeholders,
            "errors": prog.errors,
            "roots": len(roots),
            "elapsed_seconds": round(self.clock.now_monotonic() - started, 3),
        }

    def _run_dedupe_scan(self, ctx: JobContext) -> dict[str, int | float | str | bool]:
        ctx.report_progress(0, 0, "Grouping indexed files by size @ ")
        groups = self.dedupe_service.find_duplicates(
            cancel_event=ctx.cancel_event,
            on_progress=lambda done, total, msg: ctx.report_progress(done, total, f"{msg} @ "),
        )
        with self._results_lock:
            self._last_dedupe = groups
        reclaim = sum(g.reclaimable_bytes for g in groups)
        return {"groups": len(groups), "reclaimable_bytes": reclaim}

    def _run_lifecycle_scan(self, ctx: JobContext) -> dict[str, int | float | str | bool]:
        ctx.report_progress(0, 1, "Evaluating lifecycle rules")
        records = self.index_db.list_all_files()
        raw_cands = self.lifecycle_service.find_candidates(records)
        live_cands: list[LifecycleCandidate] = []
        for cand in raw_cands:
            if self.fs.exists(self.policy.normalize(cand.display_path)):
                live_cands.append(cand)
            else:
                self.index_db.delete_file_record(cand.path_key)
        cands = tuple(live_cands)
        with self._results_lock:
            self._last_lifecycle = cands
        total_bytes = sum(c.allocated_size_bytes for c in cands)
        ctx.report_progress(len(cands), len(cands), f"Found {len(cands)} lifecycle candidates")
        return {"candidates": len(cands), "reclaimable_bytes": total_bytes}

    def close(self) -> None:
        self._reconcile_stop.set()
        if self._reconcile_thread is not None:
            self._reconcile_thread.join(timeout=5.0)
        if self._watcher is not None:
            self._watcher.stop()
        self.jobs.shutdown()
        if self._owned_sidecar is not None:
            self._owned_sidecar.close()
        self.index_db.close()
        self.vault_db.close()


def ensure_default_roots(settings: WinShieldSettings) -> tuple[Path, ...]:
    """Return user Libraries defaults if no explicit roots were configured."""
    if settings.watched_roots:
        return settings.watched_roots
    home = Path.home()
    defaults = [home / "Documents", home / "Downloads", home / "Desktop"]
    return tuple(p for p in defaults if p.exists())
