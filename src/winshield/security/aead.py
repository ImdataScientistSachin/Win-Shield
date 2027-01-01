"""Envelope AES-256-GCM sealing, crash-safe fsync/re-read verification, and MACs."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from winshield.core.errors import VaultIntegrityError
from winshield.core.models import SensitivityLevel, VaultItemMeta
from winshield.ports.security import (
    EncryptedBlobReceipt,
    RestoreBlobRequest,
    SealFileRequest,
)

_FORMAT_VERSION = 1


@dataclass(frozen=True, slots=True)
class _BlobDecryptSpec:
    blob_path: Path
    vault_id: str
    kek_id: str
    master_kek: bytes
    content_nonce: bytes
    dek_wrap_nonce: bytes
    wrapped_dek: bytes
    aad: bytes


def _aad_for_blob(vault_id: str, kek_id: str, path_key: str, original_name: str) -> bytes:
    return f"wsv1|{vault_id}|{kek_id}|{path_key}|{original_name}".encode()


def _derive_meta_mac_key(master_kek: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"winshield-meta-mac-v1",
    ).derive(master_kek)


def _blob_path(vault_dir_path: str, vault_id: str) -> Path:
    return Path(vault_dir_path) / f"{vault_id}.wsv"


def _write_atomic_fsync(tmp_path: Path, final_path: Path, data: bytes) -> None:
    tmp_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(tmp_path, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, final_path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _build_envelope_bytes(req: SealFileRequest, plaintext: bytes, sha_plain: str) -> bytes:
    header = json.dumps(
        {
            "v": _FORMAT_VERSION,
            "vault_id": req.vault_id,
            "kek_id": req.kek_id,
            "original_display_path": req.original_display_path,
            "original_name": req.original_name,
            "size_bytes": len(plaintext),
            "sha256_plain": sha_plain,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    return len(header).to_bytes(4, "big") + header + plaintext


class AesGcmVaultCrypto:
    """Implements envelope encryption with distinct nonces and disk round-trip verification."""

    def __init__(self, *, max_file_bytes: int = 256 * 1024 * 1024) -> None:
        self._max_file_bytes = max_file_bytes

    def wrap_kek(self, key: bytes, master_kek: bytes, nonce: bytes) -> bytes:
        return AESGCM(key).encrypt(nonce, master_kek, b"winshield-kek-wrap-v1")

    def unwrap_kek(self, key: bytes, wrapped_kek: bytes, nonce: bytes) -> bytes:
        try:
            return AESGCM(key).decrypt(nonce, wrapped_kek, b"winshield-kek-wrap-v1")
        except InvalidTag as exc:
            raise VaultIntegrityError(
                code="VAULT_KEK_UNWRAP_FAILED",
                message="Invalid passphrase, recovery key, or tampered KEK envelope.",
                remediation="Verify your passphrase or use your verified Recovery Key.",
            ) from exc

    def seal_file_to_vault(self, req: SealFileRequest, master_kek: bytes) -> EncryptedBlobReceipt:
        """Encrypt file atomically and re-read from disk to prove decryption + SHA-256."""
        src_size = os.path.getsize(req.source_extended_path)
        if src_size > self._max_file_bytes:
            limit_mb = self._max_file_bytes // (1024 * 1024)
            raise VaultIntegrityError(
                code="VAULT_FILE_TOO_LARGE",
                message=f"Source exceeds the {limit_mb} MB memory-safe Vault file size limit.",
                remediation="Split large archives or raise WINSHIELD_MAX_VAULT_FILE_BYTES.",
            )
        with open(req.source_extended_path, "rb") as fh:
            plaintext = fh.read()
        sha_plain = hashlib.sha256(plaintext).hexdigest()
        dek = secrets.token_bytes(32)
        content_nonce = secrets.token_bytes(12)
        dek_wrap_nonce = secrets.token_bytes(12)
        aad = _aad_for_blob(req.vault_id, req.kek_id, req.original_path_key, req.original_name)

        envelope = _build_envelope_bytes(req, plaintext, sha_plain)
        ciphertext = AESGCM(dek).encrypt(content_nonce, envelope, aad)
        wrapped_dek = AESGCM(master_kek).encrypt(dek_wrap_nonce, dek, aad)

        final_blob = _blob_path(req.vault_dir_path, req.vault_id)
        _write_atomic_fsync(final_blob.with_suffix(".wsv.tmp"), final_blob, ciphertext)

        spec = _BlobDecryptSpec(
            blob_path=final_blob,
            vault_id=req.vault_id,
            kek_id=req.kek_id,
            master_kek=master_kek,
            content_nonce=content_nonce,
            dek_wrap_nonce=dek_wrap_nonce,
            wrapped_dek=wrapped_dek,
            aad=aad,
        )
        if self._decrypt_and_hash(spec) != sha_plain:
            final_blob.unlink(missing_ok=True)
            raise VaultIntegrityError(
                code="VAULT_ROUNDTRIP_HASH_MISMATCH",
                message="Disk re-read SHA-256 mismatch after vault write.",
                remediation="Original file was left untouched; check storage health.",
            )

        return self._build_receipt(req, len(plaintext), sha_plain, (spec, master_kek))

    def _build_receipt(
        self,
        req: SealFileRequest,
        size_bytes: int,
        sha_plain: str,
        key_pair: tuple[_BlobDecryptSpec, bytes],
    ) -> EncryptedBlobReceipt:
        spec, master_kek = key_pair
        c_nonce_b64 = base64.b64encode(spec.content_nonce).decode("ascii")
        d_nonce_b64 = base64.b64encode(spec.dek_wrap_nonce).decode("ascii")
        w_dek_b64 = base64.b64encode(spec.wrapped_dek).decode("ascii")
        item = VaultItemMeta(
            vault_id=req.vault_id,
            kek_id=req.kek_id,
            original_path_key=req.original_path_key,
            original_display_path=req.original_display_path,
            original_name=req.original_name,
            size_bytes=size_bytes,
            sha256_plain=sha_plain,
            content_nonce_b64=c_nonce_b64,
            dek_wrap_nonce_b64=d_nonce_b64,
            wrapped_dek_b64=w_dek_b64,
            metadata_mac_b64="",
            format_version=_FORMAT_VERSION,
            sensitivity_level=SensitivityLevel.NONE,
            locked_at_utc="",
        )
        return EncryptedBlobReceipt(
            size_bytes=size_bytes,
            sha256_plain=sha_plain,
            content_nonce_b64=c_nonce_b64,
            dek_wrap_nonce_b64=d_nonce_b64,
            wrapped_dek_b64=w_dek_b64,
            metadata_mac_b64=self.compute_metadata_mac(master_kek, item),
            format_version=_FORMAT_VERSION,
        )

    def verify_blob_from_disk(
        self, vault_dir_path: str, master_kek: bytes, item: VaultItemMeta
    ) -> str:
        expected_mac = self.compute_metadata_mac(master_kek, item)
        if not hmac.compare_digest(expected_mac, item.metadata_mac_b64):
            raise VaultIntegrityError(
                code="VAULT_METADATA_TAMPERED",
                message=f"Vault item metadata MAC failed for '{item.vault_id}'.",
                remediation="Possible tampering in vault.db; inspect audit_log.",
            )
        spec = _BlobDecryptSpec(
            blob_path=_blob_path(vault_dir_path, item.vault_id),
            vault_id=item.vault_id,
            kek_id=item.kek_id,
            master_kek=master_kek,
            content_nonce=base64.b64decode(item.content_nonce_b64),
            dek_wrap_nonce=base64.b64decode(item.dek_wrap_nonce_b64),
            wrapped_dek=base64.b64decode(item.wrapped_dek_b64),
            aad=_aad_for_blob(
                item.vault_id, item.kek_id, item.original_path_key, item.original_name
            ),
        )
        return self._decrypt_and_hash(spec)

    def restore_vault_blob(self, req: RestoreBlobRequest) -> None:
        expected_mac = self.compute_metadata_mac(req.master_kek, req.item)
        if not hmac.compare_digest(expected_mac, req.item.metadata_mac_b64):
            raise VaultIntegrityError(
                code="VAULT_METADATA_TAMPERED",
                message=f"Vault item metadata MAC failed for '{req.item.vault_id}'.",
                remediation="Refused restore because metadata was modified.",
            )
        blob = _blob_path(req.vault_dir_path, req.item.vault_id)
        spec = _BlobDecryptSpec(
            blob_path=blob,
            vault_id=req.item.vault_id,
            kek_id=req.item.kek_id,
            master_kek=req.master_kek,
            content_nonce=base64.b64decode(req.item.content_nonce_b64),
            dek_wrap_nonce=base64.b64decode(req.item.dek_wrap_nonce_b64),
            wrapped_dek=base64.b64decode(req.item.wrapped_dek_b64),
            aad=_aad_for_blob(
                req.item.vault_id,
                req.item.kek_id,
                req.item.original_path_key,
                req.item.original_name,
            ),
        )
        plaintext = self._decrypt_payload(spec)
        if hashlib.sha256(plaintext).hexdigest() != req.item.sha256_plain:
            raise VaultIntegrityError(
                code="VAULT_PLAINTEXT_HASH_MISMATCH",
                message="Decrypted vault payload failed SHA-256 integrity check.",
                remediation="Vault blob may be corrupt.",
            )
        dest_path = Path(req.dest_extended_path)
        _write_atomic_fsync(Path(str(dest_path) + ".winshield_restore.tmp"), dest_path, plaintext)
        blob.unlink(missing_ok=True)

    def compute_metadata_mac(self, master_kek: bytes, item: VaultItemMeta) -> str:
        mac_key = _derive_meta_mac_key(master_kek)
        msg = (
            f"{item.vault_id}|{item.kek_id}|{item.original_path_key}|"
            f"{item.original_display_path}|{item.original_name}|"
            f"{item.size_bytes}|{item.sha256_plain}"
        ).encode()
        digest = hmac.new(mac_key, msg, hashlib.sha256).digest()
        return base64.b64encode(digest).decode("ascii")

    def sign_lease(self, signing_key: bytes, payload: str) -> str:
        return hmac.new(signing_key, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def verify_lease_sig(self, signing_key: bytes, payload: str, sig_hex: str) -> bool:
        expected = self.sign_lease(signing_key, payload)
        return hmac.compare_digest(expected, sig_hex)

    def sha256_hex(self, raw: bytes) -> str:
        return hashlib.sha256(raw).hexdigest()

    def _decrypt_and_hash(self, spec: _BlobDecryptSpec) -> str:
        return hashlib.sha256(self._decrypt_payload(spec)).hexdigest()

    def _decrypt_payload(self, spec: _BlobDecryptSpec) -> bytes:
        if not spec.blob_path.exists():
            raise VaultIntegrityError(
                code="VAULT_BLOB_MISSING",
                message=f"Encrypted vault blob missing: '{spec.blob_path.name}'.",
                remediation="Restore the vault directory from backup.",
            )
        ciphertext = spec.blob_path.read_bytes()
        try:
            dek = AESGCM(spec.master_kek).decrypt(spec.dek_wrap_nonce, spec.wrapped_dek, spec.aad)
            envelope = AESGCM(dek).decrypt(spec.content_nonce, ciphertext, spec.aad)
        except InvalidTag as exc:
            raise VaultIntegrityError(
                code="VAULT_BLOB_DECRYPT_FAILED",
                message="AEAD authentication tag verification failed.",
                remediation="Verify Vault key and blob integrity.",
            ) from exc
        if len(envelope) < 4:
            raise VaultIntegrityError(
                code="VAULT_ENVELOPE_CORRUPT",
                message="Decrypted vault envelope is truncated.",
                remediation="Vault blob header is damaged; restore from backup.",
            )
        hdr_len = int.from_bytes(envelope[:4], "big")
        if hdr_len <= 0 or (4 + hdr_len) > len(envelope):
            raise VaultIntegrityError(
                code="VAULT_ENVELOPE_CORRUPT",
                message="Decrypted vault envelope header length is out of bounds.",
                remediation="Vault blob header is damaged; restore from backup.",
            )
        try:
            hdr = json.loads(envelope[4 : 4 + hdr_len].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultIntegrityError(
                code="VAULT_ENVELOPE_CORRUPT",
                message="Decrypted vault envelope header is not valid JSON.",
                remediation="Vault blob header is damaged; restore from backup.",
            ) from exc
        payload = envelope[4 + hdr_len :]
        if (
            not isinstance(hdr, dict)
            or int(hdr.get("v", 0)) != _FORMAT_VERSION
            or int(hdr.get("size_bytes", -1)) != len(payload)
            or hdr.get("vault_id") != spec.vault_id
            or hdr.get("kek_id") != spec.kek_id
            or hashlib.sha256(payload).hexdigest() != str(hdr.get("sha256_plain", ""))
        ):
            raise VaultIntegrityError(
                code="VAULT_ENVELOPE_HEADER_MISMATCH",
                message="Encrypted vault header metadata failed version, ID, or hash check.",
                remediation="Inspect vault integrity and audit log.",
            )
        return payload
