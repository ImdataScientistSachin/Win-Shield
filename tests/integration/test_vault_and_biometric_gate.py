"""Integration tests for split vault.db, Argon2id+DPAPI crypto, audit chain, and VeriFace."""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

import httpx
import pytest

from tests.fakes.fake_system import FakeClock, FakeEntropy
from winshield.core.errors import (
    RateLimitExceededError,
    RecoveryNotVerifiedError,
    SidecarVerificationError,
    VaultIntegrityError,
    VaultLockedError,
)
from winshield.core.models import AssuranceClass, VaultLease
from winshield.core.vault_service import VaultDeps, VaultService
from winshield.index.scanner import IncrementalScanner, ScanOptions
from winshield.platform.paths import WindowsPathPolicy
from winshield.platform.win32_fs import WindowsFileSystem
from winshield.ports.security import BiometricVerifyRequest
from winshield.security.aead import AesGcmVaultCrypto
from winshield.security.argon2_kdf import Argon2KdfAdapter
from winshield.security.dpapi_win32 import WindowsDpapiAdapter
from winshield.security.veriface_client import VeriFaceSidecarClient
from winshield.store.index_db import SqliteIndexStore
from winshield.store.vault_db import SqliteVaultStore


def _build_vault(
    tmp_path: Path,
) -> tuple[VaultService, SqliteVaultStore, SqliteIndexStore, FakeClock, Path]:
    data_dir = tmp_path / "winshield_data"
    policy = WindowsPathPolicy(data_dir)
    fs = WindowsFileSystem(policy)
    idx_store = SqliteIndexStore(data_dir / "index.db")
    vlt_store = SqliteVaultStore(data_dir / "vault.db")
    clock = FakeClock()
    deps = VaultDeps(
        policy=policy,
        fs=fs,
        index_repo=idx_store,
        vault_repo=vlt_store,
        audit_repo=vlt_store,
        kdf=Argon2KdfAdapter(time_cost=1, memory_cost_kib=8192, parallelism=1),
        dpapi=WindowsDpapiAdapter(),
        crypto=AesGcmVaultCrypto(),
        clock=clock,
        entropy=FakeEntropy(),
        vault_dir_path=str(data_dir / "vault"),
        lease_ttl_seconds=120,
    )
    return VaultService(deps), vlt_store, idx_store, clock, data_dir


@pytest.mark.windows
def test_vault_full_lifecycle_recovery_tamper_and_fts_purge(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("SKIPPED-BY-PLATFORM: Windows DPAPI required")

    svc, vlt_store, idx_store, clock, data_dir = _build_vault(tmp_path)
    try:
        docs = tmp_path / "docs"
        docs.mkdir()
        secret_file = docs / "my_notes.txt"
        payload = b"Sensitive tax and passport details: 1234567890"
        secret_file.write_bytes(payload)

        # Index the file first to confirm FTS purge on vault lock.
        policy = WindowsPathPolicy(data_dir)
        scanner = IncrementalScanner(policy, WindowsFileSystem(policy), idx_store, clock)
        scanner.scan_roots([policy.normalize(str(docs))], ScanOptions())
        assert idx_store.count_files() == 1

        recovery_key = svc.initialize_vault("SuperSecretPass!99", fallback_pin="847291")
        lease = svc.unlock_with_passphrase("SuperSecretPass!99")

        # Must block locking until Recovery Key is explicitly confirmed.
        with pytest.raises(RecoveryNotVerifiedError):
            svc.lock_file(str(secret_file), lease)
        assert secret_file.exists()

        svc.confirm_recovery_key(recovery_key)
        item = svc.lock_file(str(secret_file), lease)
        assert not secret_file.exists()
        assert (data_dir / "vault" / f"{item.vault_id}.wsv").exists()
        assert svc.self_test() is True

        # Rule N3: FTS rows must be purged on vault lock.
        with sqlite3.connect(data_dir / "index.db") as con:
            fts_count = con.execute("SELECT COUNT(*) FROM files_fts").fetchone()[0]
        assert fts_count == 0

        # Tampering with vault_items metadata in vault.db must be caught by metadata_mac_b64.
        with sqlite3.connect(data_dir / "vault.db") as con:
            con.execute("UPDATE vault_items SET original_name = 'swapped.txt'")
            con.commit()
        with pytest.raises(VaultIntegrityError):
            svc.unvault_file(item.vault_id, lease)

        # Restore original name and confirm clean unvault round-trip.
        with sqlite3.connect(data_dir / "vault.db") as con:
            con.execute("UPDATE vault_items SET original_name = 'my_notes.txt'")
            con.commit()
        restored_norm = svc.unvault_file(item.vault_id, lease)
        assert Path(restored_norm.display_path).read_bytes() == payload
        assert not (data_dir / "vault" / f"{item.vault_id}.wsv").exists()

        # Recovery Key resets passphrase cleanly and unlocks.
        new_lease = svc.recover_with_recovery_key(recovery_key, "BrandNewPass!2026")
        assert new_lease.assurance == AssuranceClass.WINSHIELD_PASSPHRASE

        # Oversized file (> max_vault_file_bytes) is refused safely without reading into RAM.
        small_cap_deps = VaultDeps(
            policy=WindowsPathPolicy(data_dir),
            fs=WindowsFileSystem(WindowsPathPolicy(data_dir)),
            index_repo=idx_store,
            vault_repo=vlt_store,
            audit_repo=vlt_store,
            kdf=Argon2KdfAdapter(time_cost=1, memory_cost_kib=8192, parallelism=1),
            dpapi=WindowsDpapiAdapter(),
            crypto=AesGcmVaultCrypto(max_file_bytes=10),
            clock=clock,
            entropy=FakeEntropy(),
            vault_dir_path=str(data_dir / "vault"),
            max_vault_file_bytes=10,
        )
        small_svc = VaultService(small_cap_deps)
        s_lease = small_svc.unlock_with_passphrase("BrandNewPass!2026")
        with pytest.raises(VaultIntegrityError, match="size limit"):
            small_svc.lock_file(str(secret_file), s_lease)

        # Expired lease is rejected.
        clock.advance(200.0)
        with pytest.raises(VaultLockedError):
            svc.lock_file(str(secret_file), new_lease)
    finally:
        vlt_store.close()
        idx_store.close()


@pytest.mark.windows
def test_audit_log_triggers_and_pin_rate_limiting(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("SKIPPED-BY-PLATFORM: Windows DPAPI required")

    svc, vlt_store, idx_store, clock, data_dir = _build_vault(tmp_path)
    try:
        rec = svc.initialize_vault("MasterPass!123", fallback_pin="994411")
        svc.confirm_recovery_key(rec)
        lease = svc.unlock_with_passphrase("MasterPass!123")
        assert lease.assurance == AssuranceClass.WINSHIELD_PASSPHRASE

        # Valid fallback PIN renews lease and logs WINSHIELD_FALLBACK_PIN.
        pin_lease = svc.renew_with_fallback_pin("994411")
        assert pin_lease.assurance == AssuranceClass.WINSHIELD_FALLBACK_PIN

        # 5 wrong PIN attempts trigger 300s RateLimitExceededError lockout.
        for _ in range(5):
            with pytest.raises(VaultIntegrityError):
                svc.renew_with_fallback_pin("000000")
        with pytest.raises(RateLimitExceededError):
            svc.renew_with_fallback_pin("994411")
        clock.advance(301.0)
        assert (
            svc.renew_with_fallback_pin("994411").assurance == AssuranceClass.WINSHIELD_FALLBACK_PIN
        )

        assert vlt_store.verify_chain() is True
        # SQLite BEFORE UPDATE / DELETE triggers enforce append-only audit_log.
        with sqlite3.connect(data_dir / "vault.db") as con:
            with pytest.raises(sqlite3.DatabaseError, match="append-only"):
                con.execute("DELETE FROM audit_log")
            with pytest.raises(sqlite3.DatabaseError, match="append-only"):
                con.execute("UPDATE audit_log SET outcome = 'tampered'")
    finally:
        vlt_store.close()
        idx_store.close()


@pytest.mark.windows
def test_veriface_sidecar_client_hmac_challenge_and_spoof_rejection(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("SKIPPED-BY-PLATFORM: Windows DPAPI required")

    svc, vlt_store, idx_store, clock, _data_dir = _build_vault(tmp_path)

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path == "/v1/session/init":
            return httpx.Response(
                200,
                json={
                    "session_nonce": "vf-nonce-abcdef123456",
                    "expires_at_epoch": clock.now_epoch() + 45.0,
                    "spatial_sectors": [1, -1, 1],
                },
            )
        if request.url.path == "/v1/verify":
            body = json.loads(request.content.decode("utf-8"))
            if body["frame_b64"] == "SPOOF_FRAME_DATA_00":
                return httpx.Response(
                    200,
                    json={
                        "status": "REJECT_SPOOF",
                        "assurance_level": "NONE",
                        "verified_user_id": None,
                        "reason_codes": ["MINI_FASNET_SPOOF"],
                    },
                )
            return httpx.Response(
                200,
                json={
                    "status": "PASS",
                    "assurance_level": "HIGH_ACTIVE_OPTICAL",
                    "verified_user_id": body["user_id"],
                    "reason_codes": [],
                },
            )
        return httpx.Response(404)

    client = VeriFaceSidecarClient(
        "http://127.0.0.1:8000", clock, transport=httpx.MockTransport(_handler)
    )
    try:
        rec = svc.initialize_vault("MasterPass!123")
        svc.confirm_recovery_key(rec)
        # Cold-locked biometric renew must be rejected.
        assert client.health() is True
        ch1 = client.init_challenge("alice")
        v1 = client.verify_biometric(
            BiometricVerifyRequest(
                challenge_id=ch1.challenge_id,
                user_id="alice",
                client_secret="sec",
                frame_b64="VALID_FRAME_DATA_00",
            )
        )
        assert v1.passed is True
        assert v1.assurance == AssuranceClass.VERIFACE_HIGH_ACTIVE_OPTICAL
        with pytest.raises(VaultLockedError):
            svc.renew_with_biometric(v1)

        # Replay of consumed challenge must fail.
        with pytest.raises(SidecarVerificationError, match="consumed"):
            client.verify_biometric(
                BiometricVerifyRequest(
                    challenge_id=ch1.challenge_id,
                    user_id="alice",
                    client_secret="sec",
                    frame_b64="VALID_FRAME_DATA_00",
                )
            )

        # Once unlocked with passphrase, VeriFace PASS renews lease cleanly.
        svc.unlock_with_passphrase("MasterPass!123")
        renewed: VaultLease = svc.renew_with_biometric(v1)
        assert renewed.assurance == AssuranceClass.VERIFACE_HIGH_ACTIVE_OPTICAL

        # Spoof rejection from sidecar is refused by VaultService.
        ch2 = client.init_challenge("alice")
        v2 = client.verify_biometric(
            BiometricVerifyRequest(
                challenge_id=ch2.challenge_id,
                user_id="alice",
                client_secret="sec",
                frame_b64="SPOOF_FRAME_DATA_00",
            )
        )
        assert v2.passed is False
        with pytest.raises(SidecarVerificationError):
            svc.renew_with_biometric(v2)
    finally:
        client.close()
        vlt_store.close()
        idx_store.close()
