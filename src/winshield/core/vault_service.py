"""Hardened Shield Vault lifecycle, layered KEK unlock, lease renewal, and file sealing."""

from __future__ import annotations

import threading
from dataclasses import dataclass

from winshield.core.errors import (
    PathPolicyError,
    RecoveryNotVerifiedError,
    SidecarVerificationError,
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
from winshield.core.vault_keys import (
    AttemptRateLimiter,
    VaultKeyDeps,
    build_sealed_item_meta,
    confirm_recovery_meta,
    initialize_vault_meta,
    issue_signed_lease,
    resolve_safe_export_target,
    rotate_passphrase_with_recovery,
    unwrap_passphrase_kek,
    verify_signed_lease,
)
from winshield.ports.filesystem import FileSystemPort, NormalizedPath, PathPolicyPort
from winshield.ports.security import (
    BiometricVerdict,
    DpapiPort,
    KdfPort,
    RestoreBlobRequest,
    SealFileRequest,
    VaultCryptoPort,
)
from winshield.ports.storage import AuditRepoPort, IndexRepoPort, VaultRepoPort
from winshield.ports.system import ClockPort, EntropyPort

_ALLOWED_BIOMETRIC_ASSURANCE = frozenset(
    {
        AssuranceClass.VERIFACE_HIGH_ACTIVE_OPTICAL,
        AssuranceClass.VERIFACE_MEDIUM_PASSIVE_PAD,
    }
)


@dataclass(frozen=True, slots=True)
class VaultDeps:
    """Explicit dependency bundle for VaultService."""

    policy: PathPolicyPort
    fs: FileSystemPort
    index_repo: IndexRepoPort
    vault_repo: VaultRepoPort
    audit_repo: AuditRepoPort
    kdf: KdfPort
    dpapi: DpapiPort
    crypto: VaultCryptoPort
    clock: ClockPort
    entropy: EntropyPort
    vault_dir_path: str
    lease_ttl_seconds: int = 120
    max_vault_file_bytes: int = 256 * 1024 * 1024


class VaultService:
    """Coordinates Argon2id + DPAPI Vault initialization, lease gating, and file locking."""

    def __init__(self, deps: VaultDeps) -> None:
        self._d = deps
        self._key_deps = VaultKeyDeps(
            deps.vault_repo,
            deps.audit_repo,
            deps.kdf,
            deps.dpapi,
            deps.crypto,
            deps.clock,
            deps.entropy,
        )
        self._lock = threading.RLock()
        self._lease_signing_key = deps.entropy.random_bytes(32)
        self._active_kek: bytes | None = None
        self._active_kek_id: str | None = None
        self._active_lease: VaultLease | None = None
        self._limiter = AttemptRateLimiter(deps.clock, deps.audit_repo)

    @property
    def is_session_unlocked(self) -> bool:
        with self._lock:
            return self._active_kek is not None

    @property
    def active_lease(self) -> VaultLease | None:
        with self._lock:
            if (
                self._active_lease is None
                or self._d.clock.now_epoch() > self._active_lease.expires_at_epoch
            ):
                return None
            return self._active_lease

    def initialize_vault(self, passphrase: str, fallback_pin: str | None = None) -> str:
        """Create Master KEK wrapped by Argon2id + DPAPI; returns Recovery Key."""
        with self._lock:
            return initialize_vault_meta(self._key_deps, passphrase, fallback_pin)

    def confirm_recovery_key(self, recovery_key: str) -> None:
        """Verify user recorded the Recovery Key by unwrapping the recovery envelope."""
        with self._lock:
            self._limiter.check()
            meta = self._require_meta()
            try:
                confirm_recovery_meta(self._key_deps, meta, recovery_key)
            except VaultIntegrityError:
                self._limiter.record_failure(
                    "VAULT_RECOVERY_VERIFY", AssuranceClass.WINSHIELD_PASSPHRASE
                )
                raise
            self._limiter.reset()

    def unlock_with_passphrase(self, passphrase: str) -> VaultLease:
        """Unwrap DPAPI + Argon2id Master KEK into memory and issue a short-lived lease."""
        with self._lock:
            self._limiter.check()
            meta = self._require_meta()
            try:
                master_kek = unwrap_passphrase_kek(self._key_deps, meta, passphrase)
            except VaultIntegrityError:
                self._limiter.record_failure("VAULT_UNLOCK", AssuranceClass.WINSHIELD_PASSPHRASE)
                raise

            self._limiter.reset()
            self._active_kek = master_kek
            self._active_kek_id = meta.kek_id
            lease = self._issue_lease(meta.kek_id, AssuranceClass.WINSHIELD_PASSPHRASE)
            self._audit("VAULT_UNLOCK", AssuranceClass.WINSHIELD_PASSPHRASE, meta.kek_id)
            return lease

    def renew_with_biometric(self, verdict: BiometricVerdict) -> VaultLease:
        """Renew an active Vault session lease from a validated VeriFace-Shield verdict."""
        with self._lock:
            self._limiter.check()
            kek_id = self._require_warm_kek_id()
            if not verdict.passed or verdict.assurance not in _ALLOWED_BIOMETRIC_ASSURANCE:
                self._limiter.record_failure(
                    "VAULT_BIOMETRIC_RENEW", AssuranceClass.VERIFACE_LOW_RECOGNITION_ONLY
                )
                raise SidecarVerificationError(
                    "VERIFACE_ASSURANCE_INSUFFICIENT",
                    f"Biometric gate denied access ({verdict.status}).",
                    "Retry live verification or use fallback PIN.",
                )
            self._limiter.reset()
            lease = self._issue_lease(kek_id, verdict.assurance)
            self._audit("VAULT_BIOMETRIC_RENEW", verdict.assurance, kek_id)
            return lease

    def renew_with_fallback_pin(self, pin: str) -> VaultLease:
        """Renew an active Vault session lease via rate-limited local Argon2id PIN."""
        with self._lock:
            self._limiter.check()
            meta = self._require_meta()
            self._require_warm_kek_id()
            if not meta.pin_hash_b64 or not self._d.kdf.verify_pin(meta.pin_hash_b64, pin):
                self._limiter.record_failure(
                    "VAULT_FALLBACK_PIN", AssuranceClass.WINSHIELD_FALLBACK_PIN
                )
                raise VaultIntegrityError(
                    "VAULT_INVALID_FALLBACK_PIN",
                    "Invalid fallback PIN.",
                    "Check your PIN or unlock with your primary passphrase.",
                )
            self._limiter.reset()
            lease = self._issue_lease(meta.kek_id, AssuranceClass.WINSHIELD_FALLBACK_PIN)
            self._audit("VAULT_FALLBACK_PIN", AssuranceClass.WINSHIELD_FALLBACK_PIN, meta.kek_id)
            return lease

    def _require_warm_kek_id(self) -> str:
        if self._active_kek is None or self._active_kek_id is None:
            raise VaultLockedError(
                "VAULT_COLD_LOCKED",
                "Cold Vault unlock requires your Argon2id passphrase first.",
                "Unlock the Vault with your passphrase.",
            )
        return self._active_kek_id

    def lock_vault(self) -> None:
        """Drop volatile Master KEK and revoke active unlock lease."""
        with self._lock:
            self._active_kek = None
            self._active_kek_id = None
            self._active_lease = None

    def lock_file(
        self,
        raw_path: str,
        lease: VaultLease,
        sensitivity: SensitivityLevel | None = None,
    ) -> VaultItemMeta:
        """Crash-safe lock: seal .tmp -> fsync -> replace -> verify -> db -> purge -> unlink."""
        with self._lock:
            master_kek = self._require_valid_lease(lease)
            meta = self._require_meta()
        if not meta.recovery_verified:
            raise RecoveryNotVerifiedError(
                "RECOVERY_KEY_NOT_VERIFIED",
                "Cannot lock files until the Recovery Key has been verified.",
                "Confirm your Recovery Key before locking your first file.",
            )
        norm = self._validate_lock_target(raw_path)
        entry = self._d.fs.inspect_entry(norm)
        if (
            entry.outcome != ScanOutcome.OK
            or entry.is_dir
            or entry.is_cloud_placeholder
            or entry.is_symlink_or_junction
        ):
            raise VaultIntegrityError(
                "VAULT_SOURCE_UNREADABLE",
                f"Source '{norm.display_path}' is unreadable, a link/junction, or cloud-only.",
                "Ensure the target is a local regular file unlocked by other apps.",
            )
        if entry.logical_size_bytes > self._d.max_vault_file_bytes:
            limit_mb = self._d.max_vault_file_bytes // (1024 * 1024)
            raise VaultIntegrityError(
                "VAULT_FILE_TOO_LARGE",
                f"Source exceeds the {limit_mb} MB memory-safe Vault file size limit.",
                "Split large archives or increase WINSHIELD_MAX_VAULT_FILE_BYTES.",
            )

        req = SealFileRequest(
            f"vlt-{self._d.entropy.new_id()}",
            meta.kek_id,
            norm.extended_path,
            norm.display_path,
            norm.path_key,
            entry.name,
            self._d.vault_dir_path,
        )
        receipt = self._d.crypto.seal_file_to_vault(req, master_kek)
        item = build_sealed_item_meta(
            req, entry.ext, receipt, sensitivity, self._d.clock.now_utc_iso()
        )
        self._d.vault_repo.insert_item(item)
        target_hash = self._d.crypto.sha256_hex(norm.path_key.encode("utf-8"))[:16]
        self._d.audit_repo.append_event(
            self._d.clock.now_utc_iso(), "VAULT_LOCK_FILE", lease.assurance, target_hash, "ok"
        )
        self._d.index_repo.purge_file_from_index(norm.path_key, mark_vaulted=True)
        self._d.fs.atomic_unlink(norm)
        return item

    def _validate_lock_target(self, raw_path: str) -> NormalizedPath:
        norm = self._d.policy.normalize(raw_path)
        if self._d.policy.is_system_protected(norm):
            raise PathPolicyError(
                "VAULT_PROTECTED_PATH_REFUSED",
                f"Refused to vault protected path '{norm.display_path}'.",
                "Only user files may be vaulted.",
            )
        return norm

    def unvault_file(self, vault_id: str, lease: VaultLease) -> NormalizedPath:
        """Decrypt and restore a vaulted file to its original path after verifying MAC & hash."""
        return self._restore_item(vault_id, None, lease, "VAULT_UNVAULT_FILE")

    def export_item_to_path(
        self, vault_id: str, dest_raw_path: str, lease: VaultLease
    ) -> NormalizedPath:
        """Decrypt and export a vaulted item to an explicit destination."""
        return self._restore_item(vault_id, dest_raw_path, lease, "VAULT_EXPORT_FILE")

    def export_item_to_dir(
        self, vault_id: str, dest_dir_raw: str, lease: VaultLease
    ) -> NormalizedPath:
        """Decrypt and export a vaulted item safely inside a validated destination folder."""
        with self._lock:
            self._require_valid_lease(lease)
        item = self._get_required_item(vault_id)
        dest = resolve_safe_export_target(
            self._d.policy, self._d.fs, dest_dir_raw, item.original_name
        )
        return self._restore_item(vault_id, dest.display_path, lease, "VAULT_EXPORT_FILE")

    def _get_required_item(self, vault_id: str) -> VaultItemMeta:
        item = self._d.vault_repo.get_item(vault_id)
        if item is None:
            raise VaultIntegrityError(
                "VAULT_ITEM_NOT_FOUND", f"Vault item '{vault_id}' not found.", "Refresh the list."
            )
        return item

    def _restore_item(
        self, vault_id: str, explicit_dest: str | None, lease: VaultLease, event_type: str
    ) -> NormalizedPath:
        with self._lock:
            master_kek = self._require_valid_lease(lease)
        item = self._get_required_item(vault_id)
        dest_norm = self._d.policy.normalize(explicit_dest or item.original_display_path)
        if self._d.policy.is_system_protected(dest_norm):
            raise PathPolicyError(
                "PATH_SYSTEM_PROTECTED",
                f"Refused Vault restore into protected path '{dest_norm.display_path}'.",
                "Export to a user-owned directory outside OS and Win-Shield stores.",
            )
        if self._d.fs.exists(dest_norm):
            code = "EXPORT_TARGET_EXISTS" if explicit_dest is not None else "UNVAULT_TARGET_EXISTS"
            raise VaultIntegrityError(
                code,
                f"Target already exists at '{dest_norm.display_path}'.",
                "Move or rename the existing file before restoring or exporting.",
            )
        self._d.crypto.restore_vault_blob(
            RestoreBlobRequest(self._d.vault_dir_path, dest_norm.extended_path, master_kek, item)
        )
        self._d.vault_repo.delete_item(vault_id)
        self._d.index_repo.delete_file_record(item.original_path_key)
        target_hash = self._d.crypto.sha256_hex(item.original_path_key.encode("utf-8"))[:16]
        self._d.audit_repo.append_event(
            self._d.clock.now_utc_iso(), event_type, lease.assurance, target_hash, "ok"
        )
        return dest_norm

    def recover_with_recovery_key(self, recovery_key: str, new_passphrase: str) -> VaultLease:
        """Re-wrap Master KEK under a new passphrase + current DPAPI profile."""
        with self._lock:
            self._limiter.check()
            meta = self._require_meta()
            try:
                master_kek = rotate_passphrase_with_recovery(
                    self._key_deps, meta, recovery_key, new_passphrase
                )
            except VaultIntegrityError as exc:
                if exc.code == "VAULT_KEK_UNWRAP_FAILED":
                    self._limiter.record_failure(
                        "VAULT_RECOVER", AssuranceClass.WINSHIELD_PASSPHRASE
                    )
                raise
            self._active_kek = master_kek
            self._active_kek_id = meta.kek_id
            self._limiter.reset()
            lease = self._issue_lease(meta.kek_id, AssuranceClass.WINSHIELD_PASSPHRASE)
            self._audit("VAULT_RECOVERED", AssuranceClass.WINSHIELD_PASSPHRASE, meta.kek_id)
            return lease

    def _audit(self, event_type: str, assurance: AssuranceClass, target_ref: str) -> None:
        self._d.audit_repo.append_event(
            self._d.clock.now_utc_iso(), event_type, assurance, target_ref, "ok"
        )

    def self_test(self) -> bool:
        """Verify audit chain and, if unlocked, sample vault item MAC and blob integrity."""
        if not self._d.audit_repo.verify_chain():
            return False
        with self._lock:
            kek = self._active_kek
        if kek is not None:
            for item in self._d.vault_repo.list_items():
                self._d.crypto.verify_blob_from_disk(self._d.vault_dir_path, kek, item)
        return True

    def _require_meta(self) -> VaultMeta:
        meta = self._d.vault_repo.get_meta()
        if meta is None:
            raise VaultLockedError(
                "VAULT_NOT_INITIALIZED",
                "Vault has not been initialized yet.",
                "Initialize the Vault and confirm your Recovery Key first.",
            )
        return meta

    def _issue_lease(self, kek_id: str, assurance: AssuranceClass) -> VaultLease:
        lease = issue_signed_lease(
            self._key_deps, self._lease_signing_key, kek_id, assurance, self._d.lease_ttl_seconds
        )
        self._active_lease = lease
        return lease

    def _require_valid_lease(self, lease: VaultLease) -> bytes:
        if self._active_kek is None:
            raise VaultLockedError("VAULT_LOCKED", "Vault is locked.", "Unlock the Vault first.")
        if not verify_signed_lease(
            self._key_deps, self._lease_signing_key, self._active_lease, lease
        ):
            self._active_lease = None
            raise VaultLockedError(
                "VAULT_LEASE_EXPIRED",
                "Vault unlock lease expired.",
                "Re-verify via VeriFace-Shield or passphrase/PIN.",
            )
        return self._active_kek
