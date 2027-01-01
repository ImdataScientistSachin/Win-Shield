"""In-memory fake KDF, DPAPI, and VeriFace-Shield sidecar doubles."""

from __future__ import annotations

import hashlib
import hmac

from winshield.ports.security import (
    BiometricChallenge,
    BiometricVerdict,
    BiometricVerifyRequest,
)


class FakeDpapi:
    """Reversible in-memory DPAPI double for non-Windows or isolated unit tests."""

    def protect(self, plaintext: bytes) -> bytes:
        return b"DPAPI:" + plaintext

    def unprotect(self, ciphertext: bytes) -> bytes:
        if not ciphertext.startswith(b"DPAPI:"):
            raise ValueError("Invalid fake DPAPI blob")
        return ciphertext[6:]


class FastFakeKdf:
    """Deterministic fast KDF double (avoids 64 MB Argon2id cost in rapid unit tests)."""

    def derive_key(self, secret: str, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, 100, dklen=32)

    def hash_pin(self, pin: str) -> str:
        return hashlib.sha256(f"fake-pin:{pin}".encode()).hexdigest()

    def verify_pin(self, pin_hash: str, pin: str) -> bool:
        expected = self.hash_pin(pin)
        return hmac.compare_digest(expected, pin_hash)


class FakeBiometricSidecar:
    """Controllable VeriFace-Shield sidecar fake."""

    def __init__(
        self, *, healthy: bool = True, next_verdict: BiometricVerdict | None = None
    ) -> None:
        self.healthy = healthy
        self.next_verdict = next_verdict

    def health(self) -> bool:
        return self.healthy

    def init_challenge(
        self, user_id: str, *, consent_granted: bool = True, camera_hfov_deg: float = 65.0
    ) -> BiometricChallenge:
        return BiometricChallenge(
            challenge_id="vf-fake-001",
            session_nonce="nonce-fake-1234567890",
            user_id=user_id,
            expires_at_epoch=2_000_000_000.0,
            spatial_sectors=(1, -1, 1),
            hmac_tag="fake-hmac",
        )

    def verify_biometric(self, req: BiometricVerifyRequest) -> BiometricVerdict:
        if self.next_verdict is not None:
            return self.next_verdict
        return BiometricVerdict(
            passed=True,
            status="PASS",
            assurance=None,
            reason_codes=(),
            challenge_id=req.challenge_id,
            verified_user_id=req.user_id,
        )
