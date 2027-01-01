"""Unit tests for WindowsPathPolicy canonicalization, reserved names, and self-exclusion."""

from __future__ import annotations

from pathlib import Path

import pytest

from winshield.core.errors import PathPolicyError
from winshield.platform.paths import WindowsPathPolicy


def test_normalize_canonicalizes_before_extended_prefix() -> None:
    policy = WindowsPathPolicy(Path("C:/Users/Test/AppData/Local/WinShield"))
    n1 = policy.normalize("C:\\Users\\Test\\Docs\\sub\\..\\report.txt\\")
    n2 = policy.normalize("\\\\?\\C:\\Users\\Test\\Docs\\REPORT.TXT")
    assert n1.display_path == "C:\\Users\\Test\\Docs\\report.txt"
    assert n1.extended_path == "\\\\?\\C:\\Users\\Test\\Docs\\report.txt"
    assert n1.path_key == n2.path_key
    assert n1.drive_root == "C:\\"


def test_normalize_unc_and_nfc_unicode() -> None:
    policy = WindowsPathPolicy(Path("C:/Users/Test/AppData/Local/WinShield"))
    # NFD 'e' + combining acute should normalize to NFC
    nfd_path = "C:\\Users\\Test\\Cafe\u0301.txt"
    norm = policy.normalize(nfd_path)
    assert "Caf\u00e9.txt" in norm.display_path

    unc = policy.normalize("\\\\?\\UNC\\fileserver\\share\\docs\\a.txt")
    assert unc.display_path == "\\\\fileserver\\share\\docs\\a.txt"
    assert unc.extended_path == "\\\\?\\UNC\\fileserver\\share\\docs\\a.txt"


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "   ",
        "C:\\bad\x00file.txt",
        "C:\\Users\\Test\\CON",
        "C:\\Users\\Test\\nul.txt",
        "C:\\Users\\Test\\COM1.log",
        "C:\\Users\\Test\\trailingdot.",
        "C:\\Users\\Test\\trailingspace ",
    ],
)
def test_unsafe_windows_names_are_rejected(bad_path: str) -> None:
    policy = WindowsPathPolicy(Path("C:/Users/Test/AppData/Local/WinShield"))
    with pytest.raises(PathPolicyError):
        policy.normalize(bad_path)


def test_self_exclusion_and_system_protection() -> None:
    data_dir = Path("C:/Users/Test/AppData/Local/WinShield")
    policy = WindowsPathPolicy(data_dir)

    self_db = policy.normalize("C:\\Users\\Test\\AppData\\Local\\WinShield\\index.db")
    assert policy.is_system_protected(self_db) is True
    assert policy.is_excluded(self_db) == (True, "self_or_system_protected")

    quarantine_file = policy.normalize("D:\\$WinShield\\quarantine\\act1\\secret.txt")
    assert policy.is_system_protected(quarantine_file) is True

    win_sys = policy.normalize("C:\\Windows\\System32\\cmd.exe")
    assert policy.is_system_protected(win_sys) is True

    git_obj = policy.normalize("D:\\Code\\proj\\.git\\objects\\abc")
    assert policy.is_excluded(git_obj) == (True, "excluded_segment:.git")

    normal_doc = policy.normalize("D:\\Documents\\tax_summary.txt")
    assert policy.is_system_protected(normal_doc) is False
    assert policy.is_excluded(normal_doc) == (False, None)


def test_user_defined_exclusions_segments_extensions_and_prefixes() -> None:
    policy = WindowsPathPolicy(Path("C:/Users/Test/AppData/Local/WinShield"))
    assert ".git" in policy.default_excluded_segments

    policy.set_user_exclusions(
        segments=frozenset({"dist", "Build"}),
        extensions=frozenset({"tmp", ".log"}),
        path_prefixes=("D:\\Scratch\\TempBox",),
    )

    seg_hit = policy.normalize("D:\\Repo\\dist\\bundle.js")
    assert policy.is_excluded(seg_hit) == (True, "user_segment:dist")

    ext_hit = policy.normalize("D:\\Repo\\notes\\session.LOG")
    assert policy.is_excluded(ext_hit) == (True, "user_ext:.log")

    path_exact = policy.normalize("D:\\Scratch\\TempBox")
    assert policy.is_excluded(path_exact) == (True, "user_path")

    path_child = policy.normalize("D:\\Scratch\\TempBox\\sub\\item.txt")
    assert policy.is_excluded(path_child) == (True, "user_path")

    allowed = policy.normalize("D:\\Repo\\notes\\readme.md")
    assert policy.is_excluded(allowed) == (False, None)
