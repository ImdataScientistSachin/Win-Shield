"""Bounded, redaction-first text extraction (Rule N3)."""

from __future__ import annotations

from dataclasses import dataclass

from winshield.core.errors import PathPolicyError
from winshield.core.models import SensitivityLevel
from winshield.core.sensitivity import is_metadata_only_file, scan_and_redact_text
from winshield.ports.filesystem import FileSystemPort, InspectedEntry

_INDEXABLE_TEXT_EXTS = frozenset(
    {
        ".txt",
        ".md",
        ".rst",
        ".py",
        ".js",
        ".ts",
        ".tsx",
        ".jsx",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".csv",
        ".log",
        ".xml",
        ".html",
        ".htm",
        ".sql",
        ".ps1",
        ".sh",
    }
)


@dataclass(frozen=True, slots=True)
class ExtractedMetadata:
    sensitivity_level: SensitivityLevel
    sensitivity_tags: tuple[str, ...]
    redacted_snippet: str


def extract_safe_metadata(
    fs: FileSystemPort,
    entry: InspectedEntry,
    *,
    max_extract_bytes: int,
    scan_content: bool,
) -> ExtractedMetadata:
    """Classify sensitivity and redact secrets before any text enters index.db."""
    meta_only, base_level, base_tags = is_metadata_only_file(entry.name, entry.ext)
    if meta_only or entry.is_cloud_placeholder or not scan_content:
        return ExtractedMetadata(base_level, base_tags, "")

    if entry.ext not in _INDEXABLE_TEXT_EXTS or entry.logical_size_bytes == 0:
        return ExtractedMetadata(base_level, base_tags, "")

    try:
        raw_text = fs.read_text_bounded(entry.norm_path, max_extract_bytes)
    except (OSError, PathPolicyError):
        return ExtractedMetadata(base_level, base_tags, "")

    if not raw_text:
        return ExtractedMetadata(base_level, base_tags, "")

    redacted_text, text_level, findings = scan_and_redact_text(entry.name, raw_text)
    tags = tuple(dict.fromkeys([*base_tags, *(f.rule_id for f in findings)]))
    if text_level in {SensitivityLevel.HIGH, SensitivityLevel.CRITICAL}:
        # Rule N3: flagged HIGH/CRITICAL files are indexed metadata-only.
        return ExtractedMetadata(text_level, tags, "")

    snippet = redacted_text[:1024]
    return ExtractedMetadata(text_level, tags, snippet)
