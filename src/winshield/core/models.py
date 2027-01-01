"""Canonical domain enums and immutable data models for Win-Shield."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class HardwareTier(StrEnum):
    TIER_0_LEXICAL = "TIER_0_LEXICAL"
    TIER_1_BALANCED = "TIER_1_BALANCED"
    TIER_2_RICH_LOCAL = "TIER_2_RICH_LOCAL"


class TierOverride(StrEnum):
    AUTO = "auto"
    TIER_0 = "tier0"
    TIER_1 = "tier1"
    TIER_2 = "tier2"


class ScanOutcome(StrEnum):
    OK = "ok"
    LOCKED = "locked"
    ACCESS_DENIED = "access_denied"
    TOO_LARGE = "too_large"
    CLOUD_PLACEHOLDER = "cloud_placeholder"
    NOT_FOUND = "not_found"
    TRANSIENT = "transient"
    SKIPPED_BY_POLICY = "skipped_by_policy"


class SensitivityLevel(StrEnum):
    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ActionType(StrEnum):
    QUARANTINE = "quarantine"
    RECYCLE = "recycle"
    KEEP = "keep"
    VAULT_LOCK = "vault_lock"


class ActionState(StrEnum):
    PENDING = "pending"
    DONE = "done"
    ABORTED = "aborted"
    RESTORED = "restored"
    PURGED = "purged"


class AssuranceClass(StrEnum):
    WINSHIELD_PASSPHRASE = "WINSHIELD_PASSPHRASE"
    WINSHIELD_FALLBACK_PIN = "WINSHIELD_FALLBACK_PIN"
    VERIFACE_HIGH_ACTIVE_OPTICAL = "VERIFACE_HIGH_ACTIVE_OPTICAL"
    VERIFACE_MEDIUM_PASSIVE_PAD = "VERIFACE_MEDIUM_PASSIVE_PAD"
    VERIFACE_LOW_RECOGNITION_ONLY = "VERIFACE_LOW_RECOGNITION_ONLY"


class JobKind(StrEnum):
    INDEX_SCAN = "index_scan"
    DEDUPE_SCAN = "dedupe_scan"
    LIFECYCLE_SCAN = "lifecycle_scan"


class JobStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass(frozen=True, slots=True)
class HardwareSnapshot:
    """Point-in-time hardware telemetry sample."""

    total_ram_gb: float
    available_ram_gb: float
    physical_cores: int
    logical_cores: int
    cpu_percent: float
    on_battery: bool
    process_rss_mb: float
    sampled_at_monotonic: float


@dataclass(frozen=True, slots=True)
class GovernorDecision:
    """Active resource tier and concurrency budget computed by HardwareGovernor."""

    tier: HardwareTier
    ewma_cpu_percent: float
    worker_count: int
    io_yield_ms: int
    reason: str
    is_override: bool
    snapshot: HardwareSnapshot


@dataclass(frozen=True, slots=True)
class FileIdentity:
    """Volume-scoped NTFS file identifier encoded as fixed hex to avoid 64-bit SQLite overflow."""

    volume_serial: str
    file_id: str
    nlink: int = 1


@dataclass(frozen=True, slots=True)
class FileRecord:
    """Indexed file metadata and redacted search representation."""

    path_key: str
    display_path: str
    volume_serial: str
    file_id: str
    nlink: int
    name: str
    ext: str
    logical_size_bytes: int
    allocated_size_bytes: int
    mtime_ns: int
    ctime_ns: int
    partial_hash: str | None = None
    full_hash_blake3: str | None = None
    full_hash_sha256: str | None = None
    scan_outcome: ScanOutcome = ScanOutcome.OK
    is_cloud_placeholder: bool = False
    sensitivity_level: SensitivityLevel = SensitivityLevel.NONE
    sensitivity_tags: tuple[str, ...] = ()
    is_vaulted: bool = False
    last_indexed_at_utc: str = ""
    redacted_snippet: str = ""


@dataclass(frozen=True, slots=True)
class SearchFilter:
    """Structured search query parsed from user input."""

    raw_query: str
    text_terms: tuple[str, ...] = ()
    ext: str | None = None
    min_size_bytes: int | None = None
    max_size_bytes: int | None = None
    sensitivity: SensitivityLevel | None = None
    vaulted_only: bool = False
    limit: int = 50


@dataclass(frozen=True, slots=True)
class SearchHit:
    """Ranked search match returned from index queries."""

    path_key: str
    display_path: str
    name: str
    ext: str
    logical_size_bytes: int
    mtime_ns: int
    sensitivity_level: SensitivityLevel
    sensitivity_tags: tuple[str, ...]
    is_cloud_placeholder: bool
    is_vaulted: bool
    score: float
    snippet: str = ""


@dataclass(frozen=True, slots=True)
class DuplicateCandidate:
    """One copy inside a confirmed duplicate group."""

    path_key: str
    display_path: str
    volume_serial: str
    file_id: str
    logical_size_bytes: int
    allocated_size_bytes: int
    mtime_ns: int
    is_vaulted: bool
    recommended_keep: bool
    keep_reason: str


@dataclass(frozen=True, slots=True)
class DuplicateGroup:
    """Byte-identical duplicate files sharing a content hash across distinct file IDs."""

    content_hash_blake3: str
    logical_size_bytes: int
    reclaimable_bytes: int
    candidates: tuple[DuplicateCandidate, ...]


@dataclass(frozen=True, slots=True)
class LifecycleCandidate:
    """Stale or redundant file surfaced by lifecycle rules with plain-language rationale."""

    path_key: str
    display_path: str
    rule_id: str
    rationale: str
    risk_level: str
    logical_size_bytes: int
    allocated_size_bytes: int
    age_days: int


@dataclass(frozen=True, slots=True)
class CleanupDecision:
    """Explicit user-approved decision targeting a single candidate path."""

    path_key: str
    display_path: str
    action_type: ActionType


@dataclass(frozen=True, slots=True)
class CleanupIntent:
    """Write-ahead cleanup journal record tracking reversible filesystem operations."""

    action_id: str
    action_group_id: str
    action_type: ActionType
    state: ActionState
    source_path_key: str
    source_display_path: str
    dest_path: str
    volume_serial: str
    pre_move_blake3: str
    size_bytes: int
    created_at_utc: str
    completed_at_utc: str = ""


@dataclass(frozen=True, slots=True)
class SensitivityFinding:
    """Redacted security classification match."""

    rule_id: str
    level: SensitivityLevel
    redacted_preview: str
    line_number: int


@dataclass(frozen=True, slots=True)
class VaultMeta:
    """Master vault metadata and wrapped KEK envelopes stored in vault.db."""

    kek_id: str
    kdf_algo: str
    kdf_params_json: str
    kdf_salt_b64: str
    dpapi_wrapped_kek_b64: str
    passphrase_nonce_b64: str
    recovery_wrapped_kek_b64: str
    recovery_nonce_b64: str
    recovery_verified: bool
    pin_hash_b64: str | None
    created_at_utc: str


@dataclass(frozen=True, slots=True)
class VaultItemMeta:
    """Metadata row for one envelope-encrypted Vault file."""

    vault_id: str
    kek_id: str
    original_path_key: str
    original_display_path: str
    original_name: str
    size_bytes: int
    sha256_plain: str
    content_nonce_b64: str
    dek_wrap_nonce_b64: str
    wrapped_dek_b64: str
    metadata_mac_b64: str
    format_version: int
    sensitivity_level: SensitivityLevel
    locked_at_utc: str


@dataclass(frozen=True, slots=True)
class VaultLease:
    """Short-lived HMAC-authenticated Vault unlock lease held in volatile memory."""

    lease_id: str
    kek_id: str
    assurance: AssuranceClass
    issued_at_epoch: float
    expires_at_epoch: float
    signature_hex: str


@dataclass(frozen=True, slots=True)
class AuditEntry:
    """Tamper-evident hash-chained audit record (zero raw secrets or search queries)."""

    seq_id: int
    timestamp_utc: str
    event_type: str
    actor_assurance: AssuranceClass
    target_ref_hash: str
    outcome: str
    prev_hash: str
    row_hash: str


@dataclass(frozen=True, slots=True)
class JobSnapshot:
    """Observable progress and status for an asynchronous background job."""

    job_id: str
    kind: JobKind
    status: JobStatus
    processed_items: int
    total_items: int
    message: str
    created_at_utc: str
    updated_at_utc: str
    result_summary: dict[str, int | float | str | bool] = field(default_factory=dict)
    error_code: str | None = None
    error_message: str | None = None
