"""Typed domain errors carrying stable codes and user remediation guidance (Rule R6)."""

from __future__ import annotations


class WinShieldError(Exception):
    """Base error for every user-facing or safety-critical failure in Win-Shield."""

    def __init__(self, code: str, message: str, remediation: str) -> None:
        self.code = code
        self.message = message
        self.remediation = remediation
        super().__init__(f"[{code}] {message} Remediation: {remediation}")


class PathPolicyError(WinShieldError):
    """Raised when a path violates canonicalization, reserved-name, or protection rules."""


class RecycleUnsupportedError(WinShieldError):
    """Raised when Recycle Bin safety cannot be verified (fail-closed per Rule N1)."""


class CleanupStateError(WinShieldError):
    """Raised when a cleanup action or undo transition violates journal invariants."""


class VaultLockedError(WinShieldError):
    """Raised when a Vault operation is attempted without an active, valid unlock lease."""


class VaultIntegrityError(WinShieldError):
    """Raised when ciphertext, metadata MAC, hash-chain, or DPAPI verification fails."""


class RecoveryNotVerifiedError(WinShieldError):
    """Raised when locking a file before the mandatory Recovery Key verification completes."""


class RateLimitExceededError(WinShieldError):
    """Raised when biometric or PIN verification exceeds allowed failure attempts."""


class SidecarVerificationError(WinShieldError):
    """Raised when VeriFace-Shield sidecar response or challenge binding fails validation."""


class JobStateError(WinShieldError):
    """Raised when a job request conflicts with an active job or invalid job ID."""
