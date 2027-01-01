"""Phase 0 Spike G2: Windows DPAPI + Argon2id layered KEK round-trip and boundary verification."""

from __future__ import annotations

import ctypes
import json
import os
import sys
import time
from ctypes import wintypes

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

APP_ENTROPY = b"winshield-vault-dpapi-v2-entropy"


class DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def _make_blob(data: bytes) -> tuple[DATA_BLOB, ctypes.Array[ctypes.c_char]]:
    buf = ctypes.create_string_buffer(data, len(data))
    return DATA_BLOB(len(data), buf), buf


def dpapi_protect(plaintext: bytes, entropy: bytes) -> bytes:
    in_blob, _b1 = _make_blob(plaintext)
    ent_blob, _b2 = _make_blob(entropy)
    out_blob = DATA_BLOB()
    ok = ctypes.windll.crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "WinShieldVaultKEK",
        ctypes.byref(ent_blob),
        None,
        None,
        0,  # Current User scope
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError(f"CryptProtectData failed: {ctypes.GetLastError()}")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out_blob.pbData)


def dpapi_unprotect(ciphertext: bytes, entropy: bytes) -> bytes:
    in_blob, _b1 = _make_blob(ciphertext)
    ent_blob, _b2 = _make_blob(entropy)
    out_blob = DATA_BLOB()
    ok = ctypes.windll.crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob),
        None,
        None,
        0,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError(f"CryptUnprotectData failed: {ctypes.GetLastError()}")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out_blob.pbData)


def derive_argon2id(passphrase: str, salt: bytes) -> bytes:
    return hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=3,
        memory_cost=65536,  # 64 MB
        parallelism=2,
        hash_len=32,
        type=Type.ID,
    )


def main() -> int:
    if sys.platform != "win32":
        print("G2 requires Windows.")
        return 1

    master_kek = os.urandom(32)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    passphrase = "correct-horse-battery-staple"

    t0 = time.perf_counter()
    pass_key = derive_argon2id(passphrase, salt)
    argon_ms = (time.perf_counter() - t0) * 1000.0

    # Layer 1: Encrypt master KEK with Argon2id passphrase key
    pass_wrapped_kek = AESGCM(pass_key).encrypt(nonce, master_kek, b"kek-v1")

    # Layer 2: Wrap Layer-1 ciphertext with Windows DPAPI + app entropy
    t1 = time.perf_counter()
    dpapi_blob = dpapi_protect(pass_wrapped_kek, APP_ENTROPY)
    dpapi_protect_ms = (time.perf_counter() - t1) * 1000.0

    # Positive test: unwrap DPAPI -> decrypt Argon2id
    t2 = time.perf_counter()
    unwrapped_l1 = dpapi_unprotect(dpapi_blob, APP_ENTROPY)
    dpapi_unprotect_ms = (time.perf_counter() - t2) * 1000.0
    recovered_kek = AESGCM(pass_key).decrypt(nonce, unwrapped_l1, b"kek-v1")
    roundtrip_ok = recovered_kek == master_kek

    # Negative test 1: DPAPI alone (attacker in same Windows session without passphrase)
    wrong_pass_key = derive_argon2id("wrong-passphrase", salt)
    dpapi_only_blocked = False
    try:
        AESGCM(wrong_pass_key).decrypt(nonce, unwrapped_l1, b"kek-v1")
    except InvalidTag:
        dpapi_only_blocked = True

    # Negative test 2: Wrong app entropy fails DPAPI unwrap
    wrong_entropy_blocked = False
    try:
        dpapi_unprotect(dpapi_blob, b"wrong-entropy")
    except OSError:
        wrong_entropy_blocked = True

    passed = roundtrip_ok and dpapi_only_blocked and wrong_entropy_blocked
    result = {
        "gate": "G2",
        "passed": passed,
        "argon2id_64mb_ms": round(argon_ms, 2),
        "dpapi_protect_ms": round(dpapi_protect_ms, 2),
        "dpapi_unprotect_ms": round(dpapi_unprotect_ms, 2),
        "total_unlock_ms": round(argon_ms + dpapi_unprotect_ms, 2),
        "roundtrip_ok": roundtrip_ok,
        "in_session_dpapi_only_blocked": dpapi_only_blocked,
        "wrong_entropy_blocked": wrong_entropy_blocked,
    }
    print(json.dumps(result, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
