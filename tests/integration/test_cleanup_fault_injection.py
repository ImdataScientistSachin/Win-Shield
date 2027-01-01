"""Fault-injection and reversibility integration tests for CleanupService + index.db."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.fakes.fake_filesystem import FakeRecycleProbe
from tests.fakes.fake_system import FakeClock, FakeEntropy
from winshield.core.cleanup import CleanupDeps, CleanupService
from winshield.core.errors import CleanupStateError, PathPolicyError, RecycleUnsupportedError
from winshield.core.models import (
    ActionState,
    ActionType,
    CleanupDecision,
    CleanupIntent,
    FileRecord,
)
from winshield.platform.paths import WindowsPathPolicy
from winshield.platform.quarantine import WindowsQuarantineStore
from winshield.platform.win32_fs import WindowsFileSystem
from winshield.store.index_db import SqliteIndexStore


def _make_service(
    tmp_path: Path,
    *,
    allow_recycle: bool = False,
) -> tuple[CleanupService, SqliteIndexStore, WindowsPathPolicy, WindowsFileSystem]:
    data_dir = tmp_path / "winshield_data"
    policy = WindowsPathPolicy(data_dir)
    fs = WindowsFileSystem(policy)
    quarantine = WindowsQuarantineStore(policy, fallback_root=tmp_path)
    store = SqliteIndexStore(data_dir / "index.db")
    deps = CleanupDeps(
        policy=policy,
        fs=fs,
        quarantine=quarantine,
        recycle_probe=FakeRecycleProbe(allow=allow_recycle, reason="RECYCLE_QUOTA_EXCEEDED"),
        index_repo=store,
        journal_repo=store,
        clock=FakeClock(),
        entropy=FakeEntropy(),
    )
    return CleanupService(deps), store, policy, fs


def test_quarantine_execute_and_byte_verified_undo(tmp_path: Path) -> None:
    svc, store, policy, _fs = _make_service(tmp_path)
    try:
        work = tmp_path / "docs"
        work.mkdir()
        target = work / "dup_report.txt"
        payload = b"important-reversible-content-12345"
        target.write_bytes(payload)

        norm = policy.normalize(str(target))
        q_root = policy.normalize(str(work))
        intents = svc.execute_decisions(
            [CleanupDecision(norm.path_key, norm.display_path, ActionType.QUARANTINE)],
            preferred_quarantine_root=q_root,
        )
        assert len(intents) == 1
        intent = intents[0]
        assert intent.state == ActionState.DONE
        assert not target.exists()
        assert Path(intent.dest_path).exists()

        # Byte-verified Undo restores original file identically.
        restored = svc.undo_action(intent.action_id)
        assert restored.state == ActionState.RESTORED
        assert target.read_bytes() == payload
        assert not Path(intent.dest_path).exists()
    finally:
        store.close()


def test_fault_injection_pending_reconciliation_recovers_cleanly(tmp_path: Path) -> None:
    svc, store, policy, _fs = _make_service(tmp_path)
    try:
        work = tmp_path / "work"
        work.mkdir()
        src_a = work / "aborted_before_move.txt"
        src_a.write_bytes(b"still-at-source")
        norm_a = policy.normalize(str(src_a))

        # Case A: crash between insert_pending and move -> source intact -> reconciles to ABORTED.
        store.insert_pending(
            CleanupIntent(
                action_id="act-crash-a",
                action_group_id="grp-1",
                action_type=ActionType.QUARANTINE,
                state=ActionState.PENDING,
                source_path_key=norm_a.path_key,
                source_display_path=norm_a.display_path,
                dest_path=str(work / ".winshield_quarantine" / "act-crash-a" / "aborted.txt"),
                volume_serial="0001",
                pre_move_blake3="abc",
                size_bytes=15,
                created_at_utc="2026-12-11T00:00:00+00:00",
            )
        )

        # Case B: crash after move before DONE -> reconciles to DONE and remains undoable.
        src_b = work / "moved_before_commit.txt"
        q_dir = work / ".winshield_quarantine" / "act-crash-b"
        q_dir.mkdir(parents=True)
        q_file = q_dir / "moved_before_commit.txt"
        q_payload = b"moved-safely-payload"
        q_file.write_bytes(q_payload)
        norm_b = policy.normalize(str(src_b))
        b3_hash = WindowsFileSystem(policy).stream_blake3(policy.normalize(str(q_file)))
        store.insert_pending(
            CleanupIntent(
                action_id="act-crash-b",
                action_group_id="grp-1",
                action_type=ActionType.QUARANTINE,
                state=ActionState.PENDING,
                source_path_key=norm_b.path_key,
                source_display_path=norm_b.display_path,
                dest_path=str(q_file),
                volume_serial="0001",
                pre_move_blake3=b3_hash,
                size_bytes=len(q_payload),
                created_at_utc="2026-12-11T00:00:00+00:00",
            )
        )

        resolved = svc.reconcile_on_startup()
        assert resolved == 2
        assert store.get_action("act-crash-a").state == ActionState.ABORTED  # type: ignore[union-attr]
        assert src_a.read_bytes() == b"still-at-source"
        assert store.get_action("act-crash-b").state == ActionState.DONE  # type: ignore[union-attr]

        restored_b = svc.undo_action("act-crash-b")
        assert restored_b.state == ActionState.RESTORED
        assert src_b.read_bytes() == q_payload
    finally:
        store.close()


def test_recycle_refusal_protected_path_and_undo_guardrails(tmp_path: Path) -> None:
    svc, store, policy, _fs = _make_service(tmp_path, allow_recycle=False)
    try:
        f = tmp_path / "keep_me.iso"
        f.write_bytes(b"iso-bytes")
        norm = policy.normalize(str(f))

        # Fail-closed: Recycle refusal leaves file intact on disk.
        with pytest.raises(RecycleUnsupportedError):
            svc.execute_decisions(
                [CleanupDecision(norm.path_key, norm.display_path, ActionType.RECYCLE)]
            )
        assert f.exists()

        # Protected system or vaulted paths are refused.
        with pytest.raises(PathPolicyError):
            svc.execute_decisions(
                [
                    CleanupDecision(
                        "c:\\windows\\notepad.exe",
                        "C:\\Windows\\notepad.exe",
                        ActionType.QUARANTINE,
                    )
                ]
            )

        store.upsert_files_batch(
            [
                FileRecord(
                    path_key=norm.path_key,
                    display_path=norm.display_path,
                    volume_serial="0001",
                    file_id="0001",
                    nlink=1,
                    name="keep_me.iso",
                    ext=".iso",
                    logical_size_bytes=9,
                    allocated_size_bytes=9,
                    mtime_ns=1,
                    ctime_ns=1,
                    is_vaulted=True,
                )
            ]
        )
        with pytest.raises(PathPolicyError):
            svc.execute_decisions(
                [CleanupDecision(norm.path_key, norm.display_path, ActionType.QUARANTINE)]
            )

        # Undo on non-existent or non-quarantine action is rejected.
        with pytest.raises(CleanupStateError):
            svc.undo_action("missing-action")
    finally:
        store.close()
