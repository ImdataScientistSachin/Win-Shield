"""Real Windows 11 platform tests for Win32 paths, locks, quarantine, and recycle probe."""

from __future__ import annotations

import ctypes
import os
import sys
from pathlib import Path

import pytest

from winshield.core.errors import PathPolicyError, RecycleUnsupportedError
from winshield.core.models import ScanOutcome
from winshield.platform.fs_browser import LocalDirectoryBrowser
from winshield.platform.paths import WindowsPathPolicy
from winshield.platform.quarantine import WindowsQuarantineStore
from winshield.platform.recycle_probe import WindowsRecycleProbe
from winshield.platform.win32_fs import CLOUD_PLACEHOLDER_MASK, WindowsFileSystem

pytestmark = pytest.mark.windows


def _require_windows() -> None:
    if sys.platform != "win32":
        pytest.skip("SKIPPED-BY-PLATFORM: Windows 11 required")


def test_long_path_unicode_and_hashing_roundtrip(tmp_path: Path) -> None:
    _require_windows()
    policy = WindowsPathPolicy(tmp_path / "winshield_data")
    fs = WindowsFileSystem(policy)

    deep_dir = tmp_path
    for idx in range(12):
        deep_dir = deep_dir / f"segment_{idx:02d}_long_folder_name"
    deep_file = deep_dir / "दस्तावेज़_🔒.txt"
    norm = policy.normalize(str(deep_file))
    assert len(norm.display_path) > 260

    os.makedirs(policy.normalize(str(deep_dir)).extended_path, exist_ok=True)
    with open(norm.extended_path, "wb") as fh:
        fh.write(b"hello-winshield-long-path")

    entry = fs.inspect_entry(norm)
    assert entry.outcome == ScanOutcome.OK
    assert entry.logical_size_bytes == 25
    assert len(entry.identity.volume_serial) == 16
    assert len(entry.identity.file_id) == 16
    assert fs.read_text_bounded(norm, 1024) == "hello-winshield-long-path"

    b3, sha = fs.stream_blake3_and_sha256(norm)
    assert b3 == fs.stream_blake3(norm)
    assert len(sha) == 64


def test_exclusive_locked_file_and_quarantine_roundtrip(tmp_path: Path) -> None:
    _require_windows()
    policy = WindowsPathPolicy(tmp_path / "winshield_data")
    fs = WindowsFileSystem(policy)
    quarantine = WindowsQuarantineStore(policy, fallback_root=tmp_path)

    target = tmp_path / "sample.bin"
    target.write_bytes(b"reversible-payload")
    norm = policy.normalize(str(target))
    pre_hash = fs.stream_blake3(norm)

    # Lock exclusively via CreateFileW(dwShareMode=0) and confirm open read fails cleanly.
    handle = ctypes.windll.kernel32.CreateFileW(
        norm.extended_path,
        0x80000000,  # GENERIC_READ
        0,  # exclusive share mode
        None,
        3,  # OPEN_EXISTING
        0x80,  # FILE_ATTRIBUTE_NORMAL
        None,
    )
    assert handle != -1
    try:
        with pytest.raises(PermissionError):
            fs.read_text_bounded(norm, 1024)
    finally:
        ctypes.windll.kernel32.CloseHandle(handle)

    root_norm = policy.normalize(str(tmp_path))
    q_dest = quarantine.move_to_quarantine(norm, "act-001", preferred_root=root_norm)
    assert not fs.exists(norm)
    assert fs.exists(q_dest)
    assert fs.stream_blake3(q_dest) == pre_hash

    quarantine.restore_from_quarantine(q_dest, norm)
    assert fs.exists(norm)
    assert not fs.exists(q_dest)
    assert fs.stream_blake3(norm) == pre_hash


def test_recycle_probe_fails_closed_on_oversized_and_unc(tmp_path: Path) -> None:
    _require_windows()
    policy = WindowsPathPolicy(tmp_path / "winshield_data")
    probe = WindowsRecycleProbe()

    unc = policy.normalize("\\\\fileserver\\share\\archive.iso")
    cap_unc = probe.check_capability(unc, 1024)
    assert cap_unc.is_recyclable is False

    local_f = tmp_path / "big.iso"
    local_f.write_bytes(b"x")
    norm_f = policy.normalize(str(local_f))
    cap_huge = probe.check_capability(norm_f, 500 * 1024**3)
    assert cap_huge.is_recyclable is False

    # Even if oversized or probe blocked in sandbox, send_to_recycle_bin refuses without deleting.
    if not probe.check_capability(norm_f, 1).is_recyclable:
        with pytest.raises(RecycleUnsupportedError):
            probe.send_to_recycle_bin(norm_f)
        assert local_f.exists()


def test_onedrive_bitmask_definition() -> None:
    _require_windows()
    assert CLOUD_PLACEHOLDER_MASK == 0x00441000


def test_hardlink_identity(tmp_path: Path) -> None:
    _require_windows()
    policy = WindowsPathPolicy(tmp_path / "winshield_data")
    fs = WindowsFileSystem(policy)

    a = tmp_path / "orig.txt"
    b = tmp_path / "hardlink.txt"
    a.write_bytes(b"same-inode")
    try:
        os.link(a, b)
    except PermissionError:
        pytest.skip("SKIPPED-BY-PLATFORM: CreateHardLinkW blocked by sandbox token")

    ea = fs.inspect_entry(policy.normalize(str(a)))
    eb = fs.inspect_entry(policy.normalize(str(b)))
    assert ea.identity.volume_serial == eb.identity.volume_serial
    assert ea.identity.file_id == eb.identity.file_id
    assert ea.identity.nlink == 2


def test_local_directory_browser_guardrails_and_file_mode(tmp_path: Path) -> None:
    _require_windows()
    data_dir = tmp_path / "winshield_data"
    data_dir.mkdir()
    user_folder = tmp_path / "Projects"
    user_folder.mkdir()
    excluded_dir = tmp_path / ".git"
    excluded_dir.mkdir()
    sample_file = tmp_path / "notes.txt"
    sample_file.write_text("local browse test", encoding="utf-8")

    policy = WindowsPathPolicy(data_dir)
    browser = LocalDirectoryBrowser(policy, workspace_dir=user_folder)

    drives = browser.list_drives()
    assert len(drives) >= 1
    shortcuts = browser.list_shortcuts()
    assert any(s.label == "Workspace" and s.path == str(user_folder) for s in shortcuts)

    # Directory mode: lists folders, badges protected data_dir & excluded .git, hides files.
    dir_listing = browser.browse(str(tmp_path), include_files=False)
    assert dir_listing.current_path == str(tmp_path)
    assert dir_listing.current_selectable is True
    assert len(dir_listing.breadcrumbs) >= 2
    by_name = {e.name: e for e in dir_listing.entries}
    assert "notes.txt" not in by_name
    assert by_name["Projects"].selectable is True
    assert by_name["Projects"].navigable is True
    assert by_name["winshield_data"].is_protected is True
    assert by_name["winshield_data"].selectable is False
    assert by_name["winshield_data"].navigable is False
    assert by_name["winshield_data"].badge == "PROTECTED"
    assert by_name[".git"].is_excluded is True
    assert by_name[".git"].selectable is False

    # File mode: includes files and marks selectable files for Shield Vault picker.
    file_listing = browser.browse(str(tmp_path), include_files=True)
    file_by_name = {e.name: e for e in file_listing.entries}
    assert file_by_name["notes.txt"].is_dir is False
    assert file_by_name["notes.txt"].selectable is True
    assert file_by_name["Projects"].selectable is False

    # Guardrails: direct browse into protected, missing, or file path raises PathPolicyError.
    with pytest.raises(PathPolicyError) as exc_prot:
        browser.browse(str(data_dir))
    assert exc_prot.value.code == "PATH_SYSTEM_PROTECTED"

    with pytest.raises(PathPolicyError) as exc_missing:
        browser.browse(str(tmp_path / "does_not_exist"))
    assert exc_missing.value.code == "BROWSE_PATH_NOT_FOUND"

    with pytest.raises(PathPolicyError) as exc_file:
        browser.browse(str(sample_file))
    assert exc_file.value.code == "BROWSE_NOT_A_DIRECTORY"
