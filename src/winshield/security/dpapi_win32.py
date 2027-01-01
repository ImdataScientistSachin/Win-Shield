"""Windows DPAPI Current-User protector with application entropy."""

from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes

from winshield.core.errors import VaultIntegrityError

_APP_ENTROPY = b"winshield-vault-dpapi-v2-entropy"
_DPAPI_ERR_TAXONOMY = {
    2: "different_machine_or_missing_master_key",
    13: "corrupt_ciphertext_or_wrong_entropy",
    87: "invalid_dpapi_parameter",
    0x8009000B: "wrong_user_or_credential_changed",
    -2146893813: "wrong_user_or_credential_changed",
}


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def _make_blob(data: bytes) -> tuple[_DATA_BLOB, ctypes.Array[ctypes.c_char]]:
    buf = ctypes.create_string_buffer(data, len(data))
    return _DATA_BLOB(len(data), buf), buf


class WindowsDpapiAdapter:
    """Wraps and unwraps secrets using CryptProtectData (Current User + app entropy)."""

    def __init__(self, entropy: bytes = _APP_ENTROPY) -> None:
        self._entropy = entropy

    def protect(self, plaintext: bytes) -> bytes:
        if sys.platform != "win32":
            raise VaultIntegrityError(
                code="DPAPI_PLATFORM_UNSUPPORTED",
                message="Windows DPAPI is only available on Windows.",
                remediation="Run Win-Shield on Windows 11.",
            )
        in_blob, _b1 = _make_blob(plaintext)
        ent_blob, _b2 = _make_blob(self._entropy)
        out_blob = _DATA_BLOB()
        ok = ctypes.windll.crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            "WinShieldVaultKEK",
            ctypes.byref(ent_blob),
            None,
            None,
            0,
            ctypes.byref(out_blob),
        )
        if not ok:
            err = ctypes.GetLastError()
            raise VaultIntegrityError(
                code="DPAPI_PROTECT_FAILED",
                message=f"Windows DPAPI protection failed (WinError {err}).",
                remediation="Check Windows user profile integrity.",
            )
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            ctypes.windll.kernel32.LocalFree(out_blob.pbData)

    def unprotect(self, ciphertext: bytes) -> bytes:
        if sys.platform != "win32":
            raise VaultIntegrityError(
                code="DPAPI_PLATFORM_UNSUPPORTED",
                message="Windows DPAPI is only available on Windows.",
                remediation="Run Win-Shield on Windows 11.",
            )
        in_blob, _b1 = _make_blob(ciphertext)
        ent_blob, _b2 = _make_blob(self._entropy)
        out_blob = _DATA_BLOB()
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
            err = ctypes.GetLastError()
            category = _DPAPI_ERR_TAXONOMY.get(err, "profile_corrupted_or_wrong_context")
            raise VaultIntegrityError(
                code="DPAPI_UNPROTECT_FAILED",
                message=f"Windows DPAPI unwrap failed ({category}, WinError {err}).",
                remediation="Use your Recovery Key to restore the Vault on this Windows profile.",
            )
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            ctypes.windll.kernel32.LocalFree(out_blob.pbData)
