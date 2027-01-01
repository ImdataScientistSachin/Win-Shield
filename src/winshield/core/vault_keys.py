"""Vault KEK initialization, recovery verification, passphrase rotation, and rate limiting."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass

from winshield.core.errors import (
    PathPolicyError,
    RateLimitExceededError,
    VaultIntegrityError,
    VaultLockedError,
)
from winshield.core.models import (
    AssuranceClass,
    ScanOutcome,
    SensitivityLevel,
    VaultItemMeta,
    VaultLease,
    VaultMeta,
)
from winshield.core.sensitivity import is_metadata_only_file
from winshield.ports.filesystem import FileSystemPort, NormalizedPath, PathPolicyPort
from winshield.ports.security import (
    DpapiPort,
    EncryptedBlobReceipt,
    KdfPort,
    SealFileRequest,
    VaultCryptoPort,
)
from winshield.ports.storage import AuditRepoPort, VaultRepoPort
from winshield.ports.system import ClockPort, EntropyPort


@dataclass(frozen=True, slots=True)
class VaultKeyDeps:
    """Ports required for Master KEK initialization and recovery operations."""

    vault_repo: VaultRepoPort
    audit_repo: AuditRepoPort
    kdf: KdfPort
    dpapi: DpapiPort
    crypto: VaultCryptoPort
    clock: ClockPort
    entropy: EntropyPort


class AttemptRateLimiter:
    """Tracks failed Vault/PIN attempts and enforces a 300s cooldown after 5 failures."""

    def __init__(self, clock: ClockPort, audit_repo: AuditRepoPort) -> None:
        self._clock = clock
        self._audit = audit_repo
        self.failed_attempts = 0
        self._lockout_until = 0.0

    def check(self) -> None:
        now = self._clock.now_epoch()
        if now < self._lockout_until:
            wait_s = int(self._lockout_until - now) + 1
            raise RateLimitExceededError(
                code="VAULT_RATE_LIMITED",
                message=f"Too many failed unlock attempts. Try again in {wait_s}s.",
                remediation="Wait for the cooldown before retrying.",
            )

    def reset(self) -> None:
        self.failed_attempts = 0

    def record_failure(self, event_type: str, assurance: AssuranceClass) -> None:
        self.failed_attempts += 1
        if self.failed_attempts >= 5:
            self._lockout_until = self._clock.now_epoch() + 300.0
        self._audit.append_event(
            self._clock.now_utc_iso(),
            event_type,
            assurance,
            "auth",
            f"failed_attempt_{self.failed_attempts}",
        )


def format_recovery_key(raw: bytes) -> str:
    """Format 256-bit recovery entropy into uppercase 8-hex groups."""
    hex_str = raw.hex().upper()
    return "-".join(hex_str[i : i + 8] for i in range(0, len(hex_str), 8))


def initialize_vault_meta(
    deps: VaultKeyDeps, passphrase: str, fallback_pin: str | None = None
) -> str:
    """Create Master KEK wrapped by Argon2id + DPAPI and return one-time Recovery Key."""
    if len(passphrase) < 8:
        raise VaultIntegrityError(
            code="VAULT_WEAK_PASSPHRASE",
            message="Vault passphrase must be at least 8 characters.",
            remediation="Choose a stronger passphrase.",
        )
    if deps.vault_repo.get_meta() is not None:
        raise VaultIntegrityError(
            code="VAULT_ALREADY_INITIALIZED",
            message="Vault is already initialized.",
            remediation="Unlock with your passphrase or recover using the Recovery Key.",
        )

    master_kek = deps.entropy.random_bytes(32)
    kek_id = f"kek-{deps.entropy.new_id()[:12]}"
    salt = deps.entropy.random_bytes(16)
    pass_nonce = deps.entropy.random_bytes(12)
    rec_nonce = deps.entropy.random_bytes(12)

    pass_key = deps.kdf.derive_key(passphrase, salt)
    dpapi_wrapped = deps.dpapi.protect(deps.crypto.wrap_kek(pass_key, master_kek, pass_nonce))

    recovery_key = format_recovery_key(deps.entropy.random_bytes(32))
    rec_kdf_key = deps.kdf.derive_key(recovery_key, salt)
    rec_wrapped = deps.crypto.wrap_kek(rec_kdf_key, master_kek, rec_nonce)

    pin_hash = deps.kdf.hash_pin(fallback_pin) if fallback_pin else None
    meta = VaultMeta(
        kek_id=kek_id,
        kdf_algo="argon2id",
        kdf_params_json=json.dumps({"time": 3, "mem_kib": 65536, "p": 2}),
        kdf_salt_b64=base64.b64encode(salt).decode("ascii"),
        dpapi_wrapped_kek_b64=base64.b64encode(dpapi_wrapped).decode("ascii"),
        passphrase_nonce_b64=base64.b64encode(pass_nonce).decode("ascii"),
        recovery_wrapped_kek_b64=base64.b64encode(rec_wrapped).decode("ascii"),
        recovery_nonce_b64=base64.b64encode(rec_nonce).decode("ascii"),
        recovery_verified=False,
        pin_hash_b64=pin_hash,
        created_at_utc=deps.clock.now_utc_iso(),
    )
    deps.vault_repo.save_meta(meta)
    deps.audit_repo.append_event(
        deps.clock.now_utc_iso(),
        "VAULT_INIT",
        AssuranceClass.WINSHIELD_PASSPHRASE,
        kek_id,
        "ok_recovery_pending",
    )
    return recovery_key


def rotate_passphrase_with_recovery(
    deps: VaultKeyDeps,
    meta: VaultMeta,
    recovery_key: str,
    new_passphrase: str,
) -> bytes:
    """Unwrap Master KEK via Recovery Key and re-wrap under a new passphrase + DPAPI."""
    if len(new_passphrase) < 8:
        raise VaultIntegrityError(
            code="VAULT_WEAK_PASSPHRASE",
            message="New passphrase must be at least 8 characters.",
            remediation="Choose a stronger passphrase.",
        )
    salt = base64.b64decode(meta.kdf_salt_b64)
    rec_key = deps.kdf.derive_key(recovery_key.strip(), salt)
    master_kek = deps.crypto.unwrap_kek(
        rec_key,
        base64.b64decode(meta.recovery_wrapped_kek_b64),
        base64.b64decode(meta.recovery_nonce_b64),
    )
    new_nonce = deps.entropy.random_bytes(12)
    new_pass_key = deps.kdf.derive_key(new_passphrase, salt)
    dpapi_wrapped = deps.dpapi.protect(deps.crypto.wrap_kek(new_pass_key, master_kek, new_nonce))
    updated = VaultMeta(
        kek_id=meta.kek_id,
        kdf_algo=meta.kdf_algo,
        kdf_params_json=meta.kdf_params_json,
        kdf_salt_b64=meta.kdf_salt_b64,
        dpapi_wrapped_kek_b64=base64.b64encode(dpapi_wrapped).decode("ascii"),
        passphrase_nonce_b64=base64.b64encode(new_nonce).decode("ascii"),
        recovery_wrapped_kek_b64=meta.recovery_wrapped_kek_b64,
        recovery_nonce_b64=meta.recovery_nonce_b64,
        recovery_verified=True,
        pin_hash_b64=meta.pin_hash_b64,
        created_at_utc=meta.created_at_utc,
    )
    deps.vault_repo.save_meta(updated)
    return master_kek


def confirm_recovery_meta(deps: VaultKeyDeps, meta: VaultMeta, recovery_key: str) -> None:
    """Verify user recorded the Recovery Key by unwrapping the recovery envelope."""
    salt = base64.b64decode(meta.kdf_salt_b64)
    rec_kdf_key = deps.kdf.derive_key(recovery_key.strip(), salt)
    deps.crypto.unwrap_kek(
        rec_kdf_key,
        base64.b64decode(meta.recovery_wrapped_kek_b64),
        base64.b64decode(meta.recovery_nonce_b64),
    )
    deps.vault_repo.mark_recovery_verified(meta.kek_id)
    deps.audit_repo.append_event(
        deps.clock.now_utc_iso(),
        "VAULT_RECOVERY_VERIFIED",
        AssuranceClass.WINSHIELD_PASSPHRASE,
        meta.kek_id,
        "ok",
    )


def unwrap_passphrase_kek(deps: VaultKeyDeps, meta: VaultMeta, passphrase: str) -> bytes:
    """Unwrap DPAPI + Argon2id Master KEK for cold passphrase unlock."""
    pass_wrapped = deps.dpapi.unprotect(base64.b64decode(meta.dpapi_wrapped_kek_b64))
    pass_key = deps.kdf.derive_key(passphrase, base64.b64decode(meta.kdf_salt_b64))
    return deps.crypto.unwrap_kek(
        pass_key, pass_wrapped, base64.b64decode(meta.passphrase_nonce_b64)
    )


def issue_signed_lease(
    deps: VaultKeyDeps,
    signing_key: bytes,
    kek_id: str,
    assurance: AssuranceClass,
    ttl_seconds: int,
) -> VaultLease:
    """Issue a short-lived HMAC-signed Vault unlock lease."""
    now = deps.clock.now_epoch()
    exp = now + float(ttl_seconds)
    lease_id = f"lse-{deps.entropy.new_id()[:12]}"
    payload = f"{lease_id}|{kek_id}|{assurance.value}|{now:.3f}|{exp:.3f}"
    sig = deps.crypto.sign_lease(signing_key, payload)
    return VaultLease(lease_id, kek_id, assurance, now, exp, sig)


def verify_signed_lease(
    deps: VaultKeyDeps,
    signing_key: bytes,
    active_lease: VaultLease | None,
    candidate: VaultLease,
) -> bool:
    """Validate lease signature, active session match, and expiration."""
    if active_lease is None:
        raise VaultLockedError("VAULT_LOCKED", "Vault is locked.", "Unlock the Vault first.")
    payload = (
        f"{candidate.lease_id}|{candidate.kek_id}|{candidate.assurance.value}|"
        f"{candidate.issued_at_epoch:.3f}|{candidate.expires_at_epoch:.3f}"
    )
    valid_sig = deps.crypto.verify_lease_sig(signing_key, payload, candidate.signature_hex)
    if candidate.lease_id != active_lease.lease_id or not valid_sig:
        raise VaultLockedError(
            "VAULT_LEASE_INVALID", "Vault unlock lease invalid or superseded.", "Unlock again."
        )
    return deps.clock.now_epoch() <= candidate.expires_at_epoch


def _validate_export_dir(
    policy: PathPolicyPort, fs: FileSystemPort, dest_dir_raw: str
) -> NormalizedPath:
    dir_norm = policy.normalize(dest_dir_raw)
    if policy.is_system_protected(dir_norm):
        raise PathPolicyError(
            "PATH_SYSTEM_PROTECTED",
            f"Export folder '{dir_norm.display_path}' is protected.",
            "Choose a user folder outside OS and Win-Shield stores.",
        )
    dir_entry = fs.inspect_entry(dir_norm)
    if not fs.exists(dir_norm) or dir_entry.outcome == ScanOutcome.NOT_FOUND:
        raise PathPolicyError(
            "EXPORT_DIR_NOT_FOUND",
            f"Export directory '{dir_norm.display_path}' does not exist.",
            "Select an existing folder in the directory picker.",
        )
    if dir_entry.is_symlink_or_junction:
        raise PathPolicyError(
            "EXPORT_REPARSE_POINT_REFUSED",
            f"Export folder '{dir_norm.display_path}' cannot be a symbolic link or junction.",
            "Select a real local directory instead.",
        )
    if not dir_entry.is_dir:
        raise PathPolicyError(
            "EXPORT_NOT_A_DIRECTORY",
            f"Export path '{dir_norm.display_path}' is not a directory.",
            "Select a folder rather than an individual file.",
        )
    return dir_norm


def resolve_safe_export_target(
    policy: PathPolicyPort,
    fs: FileSystemPort,
    dest_dir_raw: str,
    original_name: str,
) -> NormalizedPath:
    """Validate destination folder and item filename against traversal or reparse escapes."""
    dir_norm = _validate_export_dir(policy, fs, dest_dir_raw)
    clean_name = original_name.strip()
    if (
        not clean_name
        or clean_name in {".", ".."}
        or any(ch in clean_name for ch in ("\\", "/", ":", "\x00"))
    ):
        raise VaultIntegrityError(
            "VAULT_INVALID_ITEM_NAME",
            "Vault item metadata carries an unsafe filename.",
            "Inspect Vault integrity before exporting.",
        )
    base_disp = dir_norm.display_path.rstrip("\\")
    dest_norm = policy.normalize(f"{base_disp}\\{clean_name}")
    dir_prefix = dir_norm.path_key.rstrip("\\") + "\\"
    rel_key = (
        dest_norm.path_key[len(dir_prefix) :] if dest_norm.path_key.startswith(dir_prefix) else ""
    )
    if not rel_key or "\\" in rel_key:
        raise PathPolicyError(
            "EXPORT_PATH_TRAVERSAL_BLOCKED",
            "Export filename attempted to escape the selected destination directory.",
            "Select a valid destination folder.",
        )
    if policy.is_system_protected(dest_norm):
        raise PathPolicyError(
            "PATH_SYSTEM_PROTECTED",
            f"Export target '{dest_norm.display_path}' is protected.",
            "Choose a user folder outside OS and Win-Shield stores.",
        )
    return dest_norm


def build_sealed_item_meta(
    req: SealFileRequest,
    ext: str,
    receipt: EncryptedBlobReceipt,
    sensitivity: SensitivityLevel | None,
    locked_at_utc: str,
) -> VaultItemMeta:
    """Construct verified VaultItemMeta from sealed blob receipt and sensitivity rules."""
    _, base_level, _ = is_metadata_only_file(req.original_name, ext)
    eff_level = sensitivity or (
        base_level if base_level != SensitivityLevel.NONE else SensitivityLevel.HIGH
    )
    return VaultItemMeta(
        vault_id=req.vault_id,
        kek_id=req.kek_id,
        original_path_key=req.original_path_key,
        original_display_path=req.original_display_path,
        original_name=req.original_name,
        size_bytes=receipt.size_bytes,
        sha256_plain=receipt.sha256_plain,
        content_nonce_b64=receipt.content_nonce_b64,
        dek_wrap_nonce_b64=receipt.dek_wrap_nonce_b64,
        wrapped_dek_b64=receipt.wrapped_dek_b64,
        metadata_mac_b64=receipt.metadata_mac_b64,
        format_version=receipt.format_version,
        sensitivity_level=eff_level,
        locked_at_utc=locked_at_utc,
    )
