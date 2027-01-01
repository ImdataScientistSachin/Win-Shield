"""Labeled evaluation tests for sensitivity detection, redaction, and query parsing."""

from __future__ import annotations

from winshield.core.models import SensitivityLevel
from winshield.core.search import parse_search_query
from winshield.core.sensitivity import (
    is_metadata_only_file,
    is_valid_luhn_bin,
    is_valid_verhoeff,
    scan_and_redact_text,
)


def _luhn_check_digit(prefix: str) -> str:
    digits = [int(c) for c in prefix]
    total = 0
    for idx, num in enumerate(reversed(digits)):
        if idx % 2 == 0:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return str((10 - (total % 10)) % 10)


def _verhoeff_check_digit(prefix11: str) -> str:
    for d in "0123456789":
        if is_valid_verhoeff(prefix11 + d):
            return d
    raise AssertionError("Verhoeff digit unreachable")


def test_metadata_only_extensions_and_filenames() -> None:
    for name, ext in [(".env", ".env"), ("prod.env", ".env"), ("cert.pem", ".pem"), ("id_rsa", "")]:
        meta_only, level, _ = is_metadata_only_file(name, ext)
        assert meta_only is True
        assert level in {SensitivityLevel.HIGH, SensitivityLevel.CRITICAL}

    meta_only, level, _ = is_metadata_only_file("notes.txt", ".txt")
    assert meta_only is False
    assert level == SensitivityLevel.NONE


def test_sensitivity_precision_and_recall_corpus() -> None:
    card = "411111111111111" + _luhn_check_digit("411111111111111")
    aadhaar = "23456789012" + _verhoeff_check_digit("23456789012")
    aws_tok = "AKIA" + "IOSFODNN7EXAMPLE"
    gh_tok = "ghp_" + ("AbCdEf123456" * 3)
    pem_blk = (
        "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
    )
    high_ent = "client_secret=" + "xK9$mP2qL8vR4tZ7wN3bY6cF1jH5"[0:24].replace("$", "A")

    positives = [
        ("aws.txt", f"deploy key {aws_tok} active"),
        ("gh.txt", f"token={gh_tok}"),
        ("key.txt", pem_blk),
        ("pay.txt", f"card number is {card}"),
        ("id.txt", f"aadhaar {aadhaar}"),
        ("cfg.txt", high_ent),
        ("tax_pan.txt", "Income Tax PAN ABCPA1234F filing"),
    ]
    negatives = [
        ("lock.json", '{"integrity": "sha512-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}'),
        ("orders.csv", "order_id,amount\n991234567890,4200\n123456789012,1500\n"),
        ("bundle.js", "function a(b,c){return b+c;} var password='changeme1234567890';"),
        ("bad_card.txt", "tracking 4111111111111119 and ref 9999888877776666"),
        ("random_code.txt", "const XYZAB1234C = 10;"),
        (
            "uuid_and_sha.txt",
            f"id=550e8400-{aadhaar[:4]}-{aadhaar[4:8]}-{aadhaar[8:]} sha=a{card}f",
        ),
        ("timestamps.log", f"ts=1700000000.{aadhaar} build_ref=v2.{card}"),
        (
            "uuid_and_sha.txt",
            f"id=550e8400-{aadhaar[:4]}-{aadhaar[4:8]}-{aadhaar[8:]} sha=a{card}f",
        ),
        ("timestamps.log", f"ts=1700000000.{aadhaar} build_ref=v2.{card}"),
    ]

    tp = sum(
        1 for name, txt in positives if scan_and_redact_text(name, txt)[1] != SensitivityLevel.NONE
    )
    fp = sum(
        1 for name, txt in negatives if scan_and_redact_text(name, txt)[1] != SensitivityLevel.NONE
    )
    fn = len(positives) - tp
    precision = tp / (tp + fp)
    recall = tp / (tp + fn)
    assert precision >= 0.90
    assert recall >= 0.90

    # Verify raw secret is completely replaced in redacted output.
    redacted, level, findings = scan_and_redact_text("aws.txt", f"key={aws_tok} card={card}")
    assert aws_tok not in redacted
    assert card not in redacted
    assert "[REDACTED:AWS_ACCESS_KEY]" in redacted
    assert level == SensitivityLevel.CRITICAL
    assert len(findings) == 2
    assert is_valid_luhn_bin(card)


def test_search_query_parser_filters() -> None:
    parsed = parse_search_query("ext:pdf size:>10mb size:<50mb sensitive:high vaulted:true tax rep")
    assert parsed.ext == ".pdf"
    assert parsed.min_size_bytes == 10 * 1024 * 1024
    assert parsed.max_size_bytes == 50 * 1024 * 1024
    assert parsed.sensitivity == SensitivityLevel.HIGH
    assert parsed.vaulted_only is True
    assert parsed.text_terms == ("tax", "rep")
