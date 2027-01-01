"""Redaction-first local sensitivity classifier with Verhoeff, BIN+Luhn, and entropy gates."""

from __future__ import annotations

import bisect
import math
import re
from collections import Counter
from collections.abc import Callable

from winshield.core.models import SensitivityFinding, SensitivityLevel

_Recorder = Callable[[str, SensitivityLevel, str, int], str]

_METADATA_ONLY_EXTENSIONS = frozenset(
    {".env", ".pem", ".key", ".pfx", ".p12", ".kdbx", ".ovpn", ".asc", ".ppk", ".jks"}
)
_SENSITIVE_NAME_TOKENS = ("id_rsa", "id_ed25519", "id_ecdsa", "recovery_key", "private_key")

_PEM_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]{16,}?"
    r"-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
)
_AWS_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_GH_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{20,})\b")
_API_TOKEN_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{24,}|sk_live_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
)
_CARD_RE = re.compile(r"(?<![A-Za-z0-9_.-])\d(?:[ -]?\d){12,18}(?![A-Za-z0-9_.-])")
_AADHAAR_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])[2-9]\d{3}(?: \d{4} \d{4}|-\d{4}-\d{4}|\d{8})(?![A-Za-z0-9_.-])"
)
_PAN_RE = re.compile(r"(?<![A-Z0-9])[A-Z]{3}[PCHFATBLJG][A-Z][0-9]{4}[A-Z](?![A-Z0-9])")
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(?:password|passwd|secret|api_key|apikey|access_token|client_secret|auth_token)"
    r"\s*[:=]\s*['\"]?([^\s'\";,]{16,})['\"]?"
)

_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_LEVEL_RANK = {
    SensitivityLevel.NONE: 0,
    SensitivityLevel.LOW: 1,
    SensitivityLevel.MEDIUM: 2,
    SensitivityLevel.HIGH: 3,
    SensitivityLevel.CRITICAL: 4,
}


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    total = float(len(value))
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def is_valid_luhn_bin(digits: str) -> bool:
    """Validate payment-card length, common BIN prefix, and Luhn mod-10 checksum."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    valid_prefix = digits.startswith(("4", "34", "37", "6011", "65")) or (
        51 <= int(digits[:2]) <= 55 or 2221 <= int(digits[:4]) <= 2720
    )
    if not valid_prefix:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def is_valid_verhoeff(digits: str) -> bool:
    """Validate 12-digit Aadhaar checksum using the Verhoeff algorithm."""
    if len(digits) != 12 or not digits.isdigit() or digits[0] in {"0", "1"}:
        return False
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return c == 0


def is_metadata_only_file(name: str, ext: str) -> tuple[bool, SensitivityLevel, tuple[str, ...]]:
    """Return True for file types whose plaintext bytes must never enter the search index."""
    lower_name = name.casefold()
    lower_ext = ext.casefold()
    if lower_ext in _METADATA_ONLY_EXTENSIONS or lower_name.startswith(".env"):
        return True, SensitivityLevel.CRITICAL, ("SENSITIVE_EXTENSION",)
    for token in _SENSITIVE_NAME_TOKENS:
        if token in lower_name:
            return True, SensitivityLevel.HIGH, ("SENSITIVE_FILENAME",)
    return False, SensitivityLevel.NONE, ()


def scan_and_redact_text(
    name: str, text: str
) -> tuple[str, SensitivityLevel, tuple[SensitivityFinding, ...]]:
    """Scan text for secrets/PII and redact every match before returning indexed text."""
    findings: list[SensitivityFinding] = []
    redacted = text
    max_level = SensitivityLevel.NONE
    nl_offsets: list[int] | None = None

    def _record(rule_id: str, level: SensitivityLevel, preview: str, offset: int) -> str:
        nonlocal max_level, nl_offsets
        if _LEVEL_RANK[level] > _LEVEL_RANK[max_level]:
            max_level = level
        if nl_offsets is None:
            nl_offsets = [m.start() for m in re.finditer("\n", text)]
        line_no = bisect.bisect_right(nl_offsets, min(len(text), offset)) + 1
        findings.append(SensitivityFinding(rule_id, level, preview, line_no))
        return f"[REDACTED:{rule_id}]"

    for rule_id, level, pattern in (
        ("PEM_PRIVATE_KEY", SensitivityLevel.CRITICAL, _PEM_RE),
        ("AWS_ACCESS_KEY", SensitivityLevel.CRITICAL, _AWS_RE),
        ("GITHUB_TOKEN", SensitivityLevel.CRITICAL, _GH_RE),
        ("API_SECRET_TOKEN", SensitivityLevel.CRITICAL, _API_TOKEN_RE),
    ):

        def _replace_match(
            match: re.Match[str],
            *,
            rid: str = rule_id,
            lv: SensitivityLevel = level,
        ) -> str:
            return _record(rid, lv, f"{match.group(0)[:6]}...", match.start())

        redacted = pattern.sub(_replace_match, redacted)

    redacted = _redact_cards(redacted, _record)
    redacted = _redact_aadhaar(redacted, _record)
    redacted = _redact_pan(redacted, name, _record)
    redacted = _redact_assignments(redacted, _record)
    return redacted, max_level, tuple(findings)


def _redact_cards(text: str, recorder: _Recorder) -> str:
    def _sub(match: re.Match[str]) -> str:
        digits = re.sub(r"[ -]", "", match.group(0))
        if not is_valid_luhn_bin(digits):
            return match.group(0)
        return recorder("PAYMENT_CARD", SensitivityLevel.HIGH, f"****{digits[-4:]}", match.start())

    return _CARD_RE.sub(_sub, text)


def _redact_aadhaar(text: str, recorder: _Recorder) -> str:
    def _sub(match: re.Match[str]) -> str:
        digits = re.sub(r"[ -]", "", match.group(0))
        if not is_valid_verhoeff(digits):
            return match.group(0)
        return recorder(
            "IN_AADHAAR", SensitivityLevel.HIGH, f"XXXX-XXXX-{digits[-4:]}", match.start()
        )

    return _AADHAAR_RE.sub(_sub, text)


def _redact_pan(text: str, name: str, recorder: _Recorder) -> str:
    lower_ctx = (name + " " + text[:512]).casefold()
    has_tax_hint = any(k in lower_ctx for k in ("pan", "tax", "itr", "income", "aadhaar"))

    def _sub(match: re.Match[str]) -> str:
        if not has_tax_hint:
            return match.group(0)
        val = match.group(0)
        # PAN has no public checksum; cap confidence at MEDIUM per Rule §8.2.
        return recorder(
            "IN_PAN_CANDIDATE", SensitivityLevel.MEDIUM, f"{val[:3]}****{val[-1]}", match.start()
        )

    return _PAN_RE.sub(_sub, text)


def _redact_assignments(text: str, recorder: _Recorder) -> str:
    def _sub(match: re.Match[str]) -> str:
        secret_val = match.group(1)
        low_val = secret_val.casefold()
        if low_val.startswith(("changeme", "example", "placeholder", "dummy")):
            return match.group(0)
        if shannon_entropy(secret_val) < 3.95:
            return match.group(0)
        prefix = match.group(0)[: match.start(1) - match.start(0)]
        token = recorder(
            "HIGH_ENTROPY_SECRET", SensitivityLevel.HIGH, f"{secret_val[:3]}***", match.start()
        )
        return prefix + token

    return _SECRET_ASSIGN_RE.sub(_sub, text)
