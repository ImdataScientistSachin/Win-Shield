"""OWASP-compliant Argon2id (64 MB) key derivation and fallback PIN verification."""

from __future__ import annotations

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from argon2.low_level import Type, hash_secret_raw

_TIME_COST = 3
_MEMORY_COST_KIB = 65536
_PARALLELISM = 2
_KEY_LEN = 32


class Argon2KdfAdapter:
    """Memory-hard Argon2id KDF protecting Master KEK and local fallback PINs."""

    def __init__(
        self,
        *,
        time_cost: int = _TIME_COST,
        memory_cost_kib: int = _MEMORY_COST_KIB,
        parallelism: int = _PARALLELISM,
    ) -> None:
        self._time_cost = time_cost
        self._memory_cost_kib = memory_cost_kib
        self._parallelism = parallelism
        self._hasher = PasswordHasher(
            time_cost=time_cost,
            memory_cost=memory_cost_kib,
            parallelism=parallelism,
            hash_len=_KEY_LEN,
            type=Type.ID,
        )

    def derive_key(self, secret: str, salt: bytes) -> bytes:
        return hash_secret_raw(
            secret=secret.encode("utf-8"),
            salt=salt,
            time_cost=self._time_cost,
            memory_cost=self._memory_cost_kib,
            parallelism=self._parallelism,
            hash_len=_KEY_LEN,
            type=Type.ID,
        )

    def hash_pin(self, pin: str) -> str:
        return self._hasher.hash(pin)

    def verify_pin(self, pin_hash: str, pin: str) -> bool:
        try:
            return self._hasher.verify(pin_hash, pin)
        except (VerifyMismatchError, InvalidHashError, VerificationError):
            return False
