"""Security, KDF, DPAPI, AEAD vault crypto, and VeriFace-Shield sidecar Protocols."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from winshield.core.models import AssuranceClass, VaultItemMeta


@dataclass(frozen=True, slots=True)
class SealFileRequest:
    """Parameters to envelope-encrypt one source file into a .wsv vault blob."""

    vault_id: str
    kek_id: str
    source_extended_path: str
    original_display_path: str
    original_path_key: str
    original_name: str
    vault_dir_path: str


@dataclass(frozen=True, slots=True)
class EncryptedBlobReceipt:
    """Cryptographic metadata produced after disk round-trip verification of a .wsv blob."""

    size_bytes: int
    sha256_plain: str
    content_nonce_b64: str
    dek_wrap_nonce_b64: str
    wrapped_dek_b64: str
    metadata_mac_b64: str
    format_version: int


@dataclass(frozen=True, slots=True)
class RestoreBlobRequest:
    """Parameters to verify and decrypt a .wsv blob back to a destination path."""

    vault_dir_path: str
    dest_extended_path: str
    master_kek: bytes
    item: VaultItemMeta


@dataclass(frozen=True, slots=True)
class BiometricChallenge:
    """HMAC-bound VeriFace-Shield challenge token issued for one verification attempt."""

    challenge_id: str
    session_nonce: str
    user_id: str
    expires_at_epoch: float
    spatial_sectors: tuple[int, ...]
    hmac_tag: str


@dataclass(frozen=True, slots=True)
class BiometricVerifyRequest:
    """Payload to verify a single camera frame against a previously issued challenge."""

    challenge_id: str
    user_id: str
    client_secret: str
    frame_b64: str
    lossless_png_112_b64: str | None = None
    pcm_16khz_b64: str | None = None
    flash_sector_sign: int | None = None


@dataclass(frozen=True, slots=True)
class BiometricVerdict:
    """Validated biometric verification result bound to an active challenge."""

    passed: bool
    status: str
    assurance: AssuranceClass | None
    reason_codes: tuple[str, ...]
    challenge_id: str
    verified_user_id: str | None = None


class KdfPort(Protocol):
    """Memory-hard KDF for passphrase KEK wrapping and local fallback PIN verification."""

    def derive_key(self, secret: str, salt: bytes) -> bytes: ...

    def hash_pin(self, pin: str) -> str: ...

    def verify_pin(self, pin_hash: str, pin: str) -> bool: ...


class DpapiPort(Protocol):
    """Windows DPAPI Current-User protector with application entropy."""

    def protect(self, plaintext: bytes) -> bytes: ...

    def unprotect(self, ciphertext: bytes) -> bytes: ...


class VaultCryptoPort(Protocol):
    """Envelope AES-256-GCM file sealing, metadata MAC, and HMAC lease signing."""

    def wrap_kek(self, key: bytes, master_kek: bytes, nonce: bytes) -> bytes: ...

    def unwrap_kek(self, key: bytes, wrapped_kek: bytes, nonce: bytes) -> bytes: ...

    def seal_file_to_vault(
        self, req: SealFileRequest, master_kek: bytes
    ) -> EncryptedBlobReceipt: ...

    def verify_blob_from_disk(
        self, vault_dir_path: str, master_kek: bytes, item: VaultItemMeta
    ) -> str: ...

    def restore_vault_blob(self, req: RestoreBlobRequest) -> None: ...

    def compute_metadata_mac(self, master_kek: bytes, item: VaultItemMeta) -> str: ...

    def sign_lease(self, signing_key: bytes, payload: str) -> str: ...

    def verify_lease_sig(self, signing_key: bytes, payload: str, sig_hex: str) -> bool: ...

    def sha256_hex(self, raw: bytes) -> str: ...


class BiometricSidecarPort(Protocol):
    """Authenticated loopback adapter for VeriFace-Shield."""

    def health(self) -> bool: ...

    def init_challenge(
        self, user_id: str, *, consent_granted: bool = True, camera_hfov_deg: float = 65.0
    ) -> BiometricChallenge: ...

    def verify_biometric(self, req: BiometricVerifyRequest) -> BiometricVerdict: ...
