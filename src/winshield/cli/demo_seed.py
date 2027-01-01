"""Synthetic showcase workspace seeder and safe Vault uninstall export helpers."""

from __future__ import annotations

import os
import time
from dataclasses import asdict
from pathlib import Path

from winshield.core.errors import PathPolicyError, WinShieldError
from winshield.index.scanner import ScanOptions
from winshield.runtime import WinShieldRuntime


def _write_lf_text(path: Path, content: str) -> None:
    """Write UTF-8 text using explicit LF line endings regardless of host OS."""
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)


def _write_showcase_corpus(target_dir: Path) -> None:
    """Populate synthetic duplicate, stale, sensitive, and technical search artifacts."""
    reports = target_dir / "Reports"
    downloads = target_dir / "Downloads"
    notes = target_dir / "Engineering_Notes"
    for folder in (reports, downloads, notes):
        folder.mkdir(parents=True, exist_ok=True)

    dup_payload = (
        "Q4 2026 Infrastructure Capacity & Storage Forecast\n"
        "Summary: Consolidate redundant local archives and enforce reversible quarantine.\n"
    ) * 48
    _write_lf_text(reports / "Q4_Storage_Forecast_2026.txt", dup_payload)
    _write_lf_text(downloads / "Q4_Storage_Forecast_2026_copy.txt", dup_payload)

    stale_zip = downloads / "legacy_driver_bundle_v1.zip"
    stale_zip.write_bytes(b"PK\x03\x04" + (b"SYNTHETIC_INSTALLER_PAYLOAD_" * 512))
    old_epoch = time.time() - (95 * 86400)
    os.utime(stale_zip, (old_epoch, old_epoch))

    old_bak = notes / "workspace_state_2025.bak"
    _write_lf_text(old_bak, "Old backup snapshot pending lifecycle review.\n" * 40)
    bak_epoch = time.time() - (21 * 86400)
    os.utime(old_bak, (bak_epoch, bak_epoch))

    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    _write_lf_text(
        notes / "staging_sample.env",
        f"AWS_ACCESS_KEY_ID={fake_aws}\nAPP_ENV=local_demo\n",
    )
    fake_api = "sk_live_" + "51SyntheticShowcaseToken99887766"
    _write_lf_text(
        notes / "incident_handoff_redaction_demo.txt",
        f"Incident review note: rotate synthetic key {fake_api} before release.\n",
    )

    _write_lf_text(
        notes / "winshield_architecture_brief.md",
        "# Win-Shield Architecture Brief\n"
        "Hexagonal ports and adapters with Argon2id + Windows DPAPI envelope encryption.\n",
    )
    _write_lf_text(
        reports / "quarterly_budget_report.csv",
        "department,quarter,allocated_usd\nsecurity,Q4,42000\nplatform,Q4,68000\n",
    )


def seed_showcase_workspace(target_dir: Path, rt: WinShieldRuntime) -> dict[str, object]:
    """Create a safe, isolated synthetic folder demonstrating Search, Dedupe, Lifecycle, & Vault."""
    target_norm = rt.policy.normalize(str(target_dir))
    if rt.policy.is_system_protected(target_norm):
        raise PathPolicyError(
            code="PATH_SYSTEM_PROTECTED",
            message=f"Demo workspace '{target_norm.display_path}' targets a protected directory.",
            remediation="Choose an isolated folder outside OS directories and Win-Shield stores.",
        )
    if target_dir.exists() and not target_dir.is_dir():
        raise PathPolicyError(
            code="ROOT_NOT_DIRECTORY",
            message=f"Demo workspace '{target_norm.display_path}' is a file, not a directory.",
            remediation="Provide a directory path to --dir.",
        )

    _write_showcase_corpus(target_dir)
    rt.add_root(target_norm.display_path)
    prog = rt.scanner.scan_roots(
        [target_norm],
        ScanOptions(max_extract_bytes=rt.settings.max_extract_bytes),
    )
    groups = rt.dedupe_service.find_duplicates()
    cands = rt.lifecycle_service.find_candidates(rt.index_db.list_all_files())
    return {
        "showcase_dir": target_norm.display_path,
        "scan": asdict(prog),
        "duplicate_groups": len(groups),
        "lifecycle_candidates": len(cands),
    }


def export_vault_for_uninstall(rt: WinShieldRuntime, passphrase: str, out_dir: Path) -> int:
    """Decrypt and export all remaining Vault items into out_dir prior to uninstall."""
    items = rt.vault_db.list_items()
    if not items:
        return 0
    out_norm = rt.policy.normalize(str(out_dir))
    if rt.policy.is_system_protected(out_norm):
        raise PathPolicyError(
            code="PATH_SYSTEM_PROTECTED",
            message=(
                f"Vault export directory '{out_norm.display_path}' is inside Win-Shield data "
                "or a protected OS directory."
            ),
            remediation=(
                "Choose a --vault-out folder outside the data directory being removed "
                "and outside OS directories."
            ),
        )
    if out_dir.exists() and not out_dir.is_dir():
        raise PathPolicyError(
            code="EXPORT_DIR_NOT_DIRECTORY",
            message=f"Vault export target '{out_norm.display_path}' is a file, not a directory.",
            remediation="Pass a directory path to --vault-out.",
        )
    if not passphrase:
        raise WinShieldError(
            code="UNINSTALL_PASSPHRASE_REQUIRED",
            message="Pass --passphrase with --vault-out to decrypt Vault items before uninstall.",
            remediation="Supply --passphrase or unvault items through the UI first.",
        )
    lease = rt.vault_service.unlock_with_passphrase(passphrase)
    out_dir.mkdir(parents=True, exist_ok=True)
    exported = 0
    for item in items:
        dest_file = _unique_export_path(out_dir, item.original_name, item.vault_id)
        rt.vault_service.export_item_to_path(item.vault_id, str(dest_file), lease)
        exported += 1
    return exported


def _unique_export_path(out_dir: Path, original_name: str, vault_id: str) -> Path:
    safe_name = Path(original_name).name or f"vault_item_{vault_id[:8]}"
    candidate = out_dir / safe_name
    if not candidate.exists():
        return candidate
    stem = candidate.stem
    suffix = candidate.suffix
    tagged = out_dir / f"{stem}_{vault_id[:8]}{suffix}"
    if not tagged.exists():
        return tagged
    counter = 1
    while True:
        numbered = out_dir / f"{stem}_{vault_id[:8]}_{counter}{suffix}"
        if not numbered.exists():
            return numbered
        counter += 1
