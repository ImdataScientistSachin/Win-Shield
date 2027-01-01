"""Unit tests for JobManager lifecycle/pruning and AEAD inner-envelope integrity."""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from tests.fakes.fake_filesystem import FakeFileSystem, FakeNode, FakePathPolicy
from tests.fakes.fake_system import FakeClock, FakeEntropy
from winshield.core.errors import JobStateError, PathPolicyError, VaultIntegrityError
from winshield.core.jobs import JobContext, JobManager
from winshield.core.models import JobKind, JobStatus, SensitivityLevel, VaultItemMeta
from winshield.core.vault_keys import resolve_safe_export_target
from winshield.ports.security import RestoreBlobRequest, SealFileRequest
from winshield.security.aead import AesGcmVaultCrypto


def test_job_manager_duplicate_guard_cancel_failure_and_pruning() -> None:
    clock = FakeClock()
    mgr = JobManager(clock, FakeEntropy(), max_workers=2, max_retained_terminal=10)
    gate = threading.Event()
    started = threading.Event()

    def _blocking_worker(ctx: JobContext) -> dict[str, int | float | str | bool]:
        started.set()
        ctx.report_progress(1, 2, "Halfway")
        gate.wait(timeout=3.0)
        return {"ok": True}

    try:
        snap1 = mgr.submit(JobKind.INDEX_SCAN, _blocking_worker)
        started.wait(timeout=2.0)

        # Duplicate active job of same kind is rejected
        with pytest.raises(JobStateError, match="already active"):
            mgr.submit(JobKind.INDEX_SCAN, _blocking_worker)

        mgr.cancel(snap1.job_id)
        gate.set()
        for _ in range(30):
            if mgr.get(snap1.job_id).status == JobStatus.CANCELLED:
                break
            time.sleep(0.02)
        assert mgr.get(snap1.job_id).status == JobStatus.CANCELLED

        # Failing job records error_code and error_message
        def _boom(_ctx: JobContext) -> dict[str, int | float | str | bool]:
            raise RuntimeError("synthetic boom")

        fail_snap = mgr.submit(JobKind.DEDUPE_SCAN, _boom)
        for _ in range(30):
            if mgr.get(fail_snap.job_id).status == JobStatus.FAILED:
                break
            time.sleep(0.02)
        assert mgr.get(fail_snap.job_id).status == JobStatus.FAILED

        # Submit >10 fast jobs and verify terminal retention pruning caps dictionary size
        for i in range(14):
            clock.advance(1.0)
            s = mgr.submit(JobKind.LIFECYCLE_SCAN, lambda _c, n=i: {"run": n})
            for _ in range(30):
                if mgr.get(s.job_id).status == JobStatus.SUCCEEDED:
                    break
                time.sleep(0.01)

        assert len(mgr.list_jobs()) <= 11
    finally:
        mgr.shutdown()


def test_aead_missing_blob_and_wrong_kek_detection(tmp_path: Path) -> None:
    crypto = AesGcmVaultCrypto()
    src = tmp_path / "plain.txt"
    src.write_bytes(b"confidential envelope payload")
    vault_dir = tmp_path / "vault"
    kek = b"\x11" * 32
    wrong_kek = b"\x22" * 32

    receipt = crypto.seal_file_to_vault(
        SealFileRequest(
            vault_id="vlt-001",
            kek_id="kek-01",
            source_extended_path=str(src),
            original_display_path=str(src),
            original_path_key=str(src).casefold(),
            original_name="plain.txt",
            vault_dir_path=str(vault_dir),
        ),
        kek,
    )
    item = VaultItemMeta(
        vault_id="vlt-001",
        kek_id="kek-01",
        original_path_key=str(src).casefold(),
        original_display_path=str(src),
        original_name="plain.txt",
        size_bytes=receipt.size_bytes,
        sha256_plain=receipt.sha256_plain,
        content_nonce_b64=receipt.content_nonce_b64,
        dek_wrap_nonce_b64=receipt.dek_wrap_nonce_b64,
        wrapped_dek_b64=receipt.wrapped_dek_b64,
        metadata_mac_b64=receipt.metadata_mac_b64,
        format_version=receipt.format_version,
        sensitivity_level=SensitivityLevel.HIGH,
        locked_at_utc="2026-12-11T00:00:00Z",
    )

    with pytest.raises(VaultIntegrityError):
        crypto.verify_blob_from_disk(str(vault_dir), wrong_kek, item)

    (vault_dir / "vlt-001.wsv").unlink()
    with pytest.raises(VaultIntegrityError, match="missing"):
        crypto.restore_vault_blob(
            RestoreBlobRequest(
                vault_dir_path=str(vault_dir),
                dest_extended_path=str(tmp_path / "out.txt"),
                master_kek=kek,
                item=item,
            )
        )


def test_resolve_safe_export_target_guards_traversal_and_reparse() -> None:
    policy = FakePathPolicy("C:\\Users\\Test\\AppData\\Local\\WinShield")
    fs = FakeFileSystem(policy)

    out_norm = policy.normalize("C:\\Users\\Test\\Exports")
    fs.files[out_norm.path_key] = FakeNode(content=b"", is_dir=True)

    link_norm = policy.normalize("C:\\Users\\Test\\LinkDir")
    fs.files[link_norm.path_key] = FakeNode(content=b"", is_dir=True, is_symlink_or_junction=True)
    file_norm = fs.add_file("C:\\Users\\Test\\not_a_dir.txt", b"abc")

    # Happy path
    dest = resolve_safe_export_target(policy, fs, out_norm.display_path, "report.pdf")
    assert dest.display_path == "C:\\Users\\Test\\Exports\\report.pdf"

    # Protected directory, missing directory, junction directory, and file path rejected
    with pytest.raises(PathPolicyError) as e_prot:
        resolve_safe_export_target(policy, fs, "C:\\Windows\\System32", "report.pdf")
    assert e_prot.value.code == "PATH_SYSTEM_PROTECTED"

    with pytest.raises(PathPolicyError) as e_miss:
        resolve_safe_export_target(policy, fs, "C:\\Users\\Test\\Missing", "report.pdf")
    assert e_miss.value.code == "EXPORT_DIR_NOT_FOUND"

    with pytest.raises(PathPolicyError) as e_link:
        resolve_safe_export_target(policy, fs, link_norm.display_path, "report.pdf")
    assert e_link.value.code == "EXPORT_REPARSE_POINT_REFUSED"

    with pytest.raises(PathPolicyError) as e_file:
        resolve_safe_export_target(policy, fs, file_norm.display_path, "report.pdf")
    assert e_file.value.code == "EXPORT_NOT_A_DIRECTORY"

    # Traversal / unsafe item names rejected
    for bad_name in ("", "..", "../escape.txt", "sub\\file.txt", "C:evil.txt", "bad\x00.txt"):
        with pytest.raises(VaultIntegrityError) as e_name:
            resolve_safe_export_target(policy, fs, out_norm.display_path, bad_name)
        assert e_name.value.code == "VAULT_INVALID_ITEM_NAME"

    with pytest.raises(PathPolicyError) as e_seg:
        resolve_safe_export_target(policy, fs, out_norm.display_path, "$WinShield")
    assert e_seg.value.code == "PATH_SYSTEM_PROTECTED"
