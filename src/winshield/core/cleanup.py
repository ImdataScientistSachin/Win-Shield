"""Write-ahead reversible cleanup executor, capability-checked Recycle Bin, and Undo."""

from __future__ import annotations

from dataclasses import dataclass

from winshield.core.errors import CleanupStateError, PathPolicyError, RecycleUnsupportedError
from winshield.core.models import (
    ActionState,
    ActionType,
    CleanupDecision,
    CleanupIntent,
    ScanOutcome,
)
from winshield.ports.filesystem import (
    FileSystemPort,
    NormalizedPath,
    PathPolicyPort,
    QuarantineStorePort,
    RecycleProbePort,
)
from winshield.ports.storage import IndexRepoPort, JournalRepoPort
from winshield.ports.system import ClockPort, EntropyPort


@dataclass(frozen=True, slots=True)
class CleanupDeps:
    """Explicit dependency bundle for CleanupService."""

    policy: PathPolicyPort
    fs: FileSystemPort
    quarantine: QuarantineStorePort
    recycle_probe: RecycleProbePort
    index_repo: IndexRepoPort
    journal_repo: JournalRepoPort
    clock: ClockPort
    entropy: EntropyPort


class CleanupService:
    """Executes user-approved cleanup decisions with write-ahead intent logging."""

    def __init__(self, deps: CleanupDeps) -> None:
        self._d = deps

    def execute_decisions(
        self,
        decisions: list[CleanupDecision],
        preferred_quarantine_root: NormalizedPath | None = None,
    ) -> list[CleanupIntent]:
        """Execute user-approved decisions; never auto-deletes or falls back silently."""
        group_id = f"grp-{self._d.entropy.new_id()}"
        results: list[CleanupIntent] = []

        for decision in decisions:
            if decision.action_type == ActionType.KEEP:
                continue
            norm = self._validate_target(decision.display_path)
            if decision.action_type == ActionType.QUARANTINE:
                results.append(self._execute_quarantine(norm, group_id, preferred_quarantine_root))
            elif decision.action_type == ActionType.RECYCLE:
                results.append(self._execute_recycle(norm, group_id))
            else:
                raise CleanupStateError(
                    code="CLEANUP_UNSUPPORTED_ACTION",
                    message=f"Action '{decision.action_type.value}' is not handled by cleanup.",
                    remediation="Use Vault Lock endpoints to encrypt sensitive files.",
                )
        return results

    def undo_action(self, action_id: str) -> CleanupIntent:
        """Restore a quarantined file atomically after proving byte-for-byte integrity."""
        intent = self._get_undoable_intent(action_id)
        q_norm, orig_norm = self._verify_undo_paths_and_hash(intent)
        self._d.quarantine.restore_from_quarantine(q_norm, orig_norm)
        if not self._d.fs.exists(orig_norm):
            raise CleanupStateError(
                code="RESTORE_OUTCOME_UNVERIFIED",
                message=f"Restored file not found at '{orig_norm.display_path}'.",
                remediation="Check quarantine directory and permissions.",
            )
        completed_at = self._d.clock.now_utc_iso()
        self._d.journal_repo.mark_state(
            action_id, ActionState.RESTORED, intent.dest_path, completed_at
        )
        restored = self._d.journal_repo.get_action(action_id)
        assert restored is not None
        return restored

    def purge_quarantined(
        self,
        action_ids: list[str] | None = None,
        *,
        purge_all: bool = False,
        confirmed: bool = False,
    ) -> list[CleanupIntent]:
        """Permanently unlink explicitly confirmed quarantined items (Rule N1 compliant)."""
        if not confirmed:
            raise CleanupStateError(
                code="PURGE_CONFIRMATION_REQUIRED",
                message="Explicit confirmation is required before unlinking quarantined files.",
                remediation="Confirm permanent quarantine purge in the Cleaner panel.",
            )
        requested = [aid.strip() for aid in (action_ids or []) if aid.strip()]
        if not purge_all and not requested:
            raise CleanupStateError(
                code="PURGE_SELECTION_REQUIRED",
                message="No quarantined items were selected for purge.",
                remediation="Select one or more active quarantine rows or choose Purge All.",
            )
        candidates = (
            [
                a
                for a in self._d.journal_repo.list_actions(ActionState.DONE)
                if a.action_type == ActionType.QUARANTINE
            ]
            if purge_all
            else [self._get_undoable_intent(aid) for aid in requested]
        )
        purged: list[CleanupIntent] = []
        now_iso = self._d.clock.now_utc_iso()
        for intent in candidates:
            q_norm = self._d.policy.normalize(intent.dest_path)
            self._d.quarantine.purge_from_quarantine(q_norm)
            self._d.journal_repo.mark_state(
                intent.action_id, ActionState.PURGED, intent.dest_path, now_iso
            )
            updated = self._d.journal_repo.get_action(intent.action_id)
            if updated is not None:
                purged.append(updated)
        return purged

    def _get_undoable_intent(self, action_id: str) -> CleanupIntent:
        intent = self._d.journal_repo.get_action(action_id)
        if intent is None:
            raise CleanupStateError(
                code="CLEANUP_ACTION_NOT_FOUND",
                message=f"Unknown cleanup action '{action_id}'.",
                remediation="Verify the action ID from the cleanup journal.",
            )
        if intent.action_type != ActionType.QUARANTINE:
            raise CleanupStateError(
                code="UNDO_UNSUPPORTED_FOR_RECYCLE",
                message="Windows Recycle Bin items must be restored through Windows Recycle Bin.",
                remediation="Open Windows Recycle Bin to restore this item.",
            )
        if intent.state != ActionState.DONE:
            raise CleanupStateError(
                code="CLEANUP_INVALID_STATE_FOR_UNDO",
                message=f"Cannot undo action in state '{intent.state.value}'.",
                remediation="Only completed quarantine actions can be restored.",
            )
        return intent

    def _verify_undo_paths_and_hash(
        self, intent: CleanupIntent
    ) -> tuple[NormalizedPath, NormalizedPath]:
        q_norm = self._d.policy.normalize(intent.dest_path)
        orig_norm = self._d.policy.normalize(intent.source_display_path)
        if self._d.policy.is_system_protected(orig_norm):
            raise PathPolicyError(
                code="CLEANUP_PROTECTED_PATH_REFUSED",
                message=f"Refused restore into protected path '{orig_norm.display_path}'.",
                remediation="Inspect the quarantined file manually before restoring.",
            )
        if not self._d.fs.exists(q_norm):
            raise CleanupStateError(
                code="QUARANTINE_BLOB_MISSING",
                message=f"Quarantined file is missing: '{q_norm.display_path}'.",
                remediation="Check whether the quarantine directory was modified externally.",
            )
        if self._d.fs.exists(orig_norm):
            raise CleanupStateError(
                code="RESTORE_TARGET_EXISTS",
                message=f"Destination already exists at '{orig_norm.display_path}'.",
                remediation="Move or rename the existing file before restoring.",
            )
        try:
            actual_hash = self._d.fs.stream_blake3(q_norm)
        except OSError as exc:
            raise CleanupStateError(
                code="QUARANTINE_BLOB_UNREADABLE",
                message=f"Unable to verify quarantined file '{q_norm.display_path}'.",
                remediation="Check disk permissions on the quarantine folder.",
            ) from exc
        if actual_hash != intent.pre_move_blake3:
            raise CleanupStateError(
                code="QUARANTINE_HASH_MISMATCH",
                message="Quarantined file checksum does not match pre-move hash.",
                remediation="Inspect the quarantined file manually before restoring.",
            )
        return q_norm, orig_norm

    def reconcile_on_startup(self) -> int:
        """Resolve any interrupted PENDING cleanup intents idempotently on daemon start."""
        resolved = 0
        for intent in self._d.journal_repo.list_actions(ActionState.PENDING):
            src_norm = self._d.policy.normalize(intent.source_display_path)
            src_exists = self._d.fs.exists(src_norm)
            dest_exists = (
                self._d.fs.exists(self._d.policy.normalize(intent.dest_path))
                if intent.dest_path
                else False
            )
            now_iso = self._d.clock.now_utc_iso()
            if not src_exists and (intent.action_type == ActionType.RECYCLE or dest_exists):
                self._d.journal_repo.mark_state(
                    intent.action_id, ActionState.DONE, intent.dest_path, now_iso
                )
                self._d.index_repo.delete_file_record(intent.source_path_key)
                resolved += 1
            elif src_exists and not dest_exists:
                self._d.journal_repo.mark_state(intent.action_id, ActionState.ABORTED, "", now_iso)
                resolved += 1
        return resolved

    def _validate_target(self, raw_path: str) -> NormalizedPath:
        norm = self._d.policy.normalize(raw_path)
        if self._d.policy.is_system_protected(norm):
            raise PathPolicyError(
                code="CLEANUP_PROTECTED_PATH_REFUSED",
                message=f"Refused cleanup on protected path '{norm.display_path}'.",
                remediation=(
                    "Only user-owned files outside system and Win-Shield dirs may be cleaned."
                ),
            )
        indexed = self._d.index_repo.get_file(norm.path_key)
        if indexed is not None and indexed.is_vaulted:
            raise PathPolicyError(
                code="CLEANUP_VAULTED_FILE_REFUSED",
                message=f"Refused cleanup on vaulted file '{norm.display_path}'.",
                remediation="Manage vaulted files through Shield Vault only.",
            )
        return norm

    def _execute_quarantine(
        self,
        norm: NormalizedPath,
        group_id: str,
        preferred_root: NormalizedPath | None,
    ) -> CleanupIntent:
        """Order: inspect -> hash -> prepare dest -> PENDING -> atomic move -> verify -> DONE."""
        entry = self._d.fs.inspect_entry(norm)
        if (
            entry.outcome != ScanOutcome.OK
            or entry.is_dir
            or entry.is_symlink_or_junction
            or entry.is_cloud_placeholder
        ):
            raise CleanupStateError(
                code="CLEANUP_TARGET_UNREADABLE",
                message=(
                    f"Cannot quarantine '{norm.display_path}' (outcome: {entry.outcome.value})."
                ),
                remediation=(
                    "Ensure the target is a local regular file (not a folder, link, or locked)."
                ),
            )
        pre_hash = self._d.fs.stream_blake3(norm)
        action_id = f"act-{self._d.entropy.new_id()}"
        planned_dest = self._d.quarantine.prepare_destination(norm, action_id, preferred_root)
        intent = CleanupIntent(
            action_id=action_id,
            action_group_id=group_id,
            action_type=ActionType.QUARANTINE,
            state=ActionState.PENDING,
            source_path_key=norm.path_key,
            source_display_path=norm.display_path,
            dest_path=planned_dest.display_path,
            volume_serial=entry.identity.volume_serial,
            pre_move_blake3=pre_hash,
            size_bytes=entry.logical_size_bytes,
            created_at_utc=self._d.clock.now_utc_iso(),
        )
        self._d.journal_repo.insert_pending(intent)
        dest_norm = self._d.quarantine.move_to_quarantine(norm, action_id, preferred_root)
        if self._d.fs.exists(norm) or not self._d.fs.exists(dest_norm):
            raise CleanupStateError(
                code="QUARANTINE_OUTCOME_UNVERIFIED",
                message="Quarantine move could not be verified on disk.",
                remediation="Run startup reconciliation and check disk permissions.",
            )
        completed_at = self._d.clock.now_utc_iso()
        self._d.journal_repo.mark_state(
            action_id, ActionState.DONE, dest_norm.display_path, completed_at
        )
        self._d.index_repo.delete_file_record(norm.path_key)
        final_intent = self._d.journal_repo.get_action(action_id)
        assert final_intent is not None
        return final_intent

    def _execute_recycle(self, norm: NormalizedPath, group_id: str) -> CleanupIntent:
        """Order: inspect -> probe capability (fail closed) -> PENDING -> send2trash -> verify."""
        entry = self._d.fs.inspect_entry(norm)
        if (
            entry.outcome != ScanOutcome.OK
            or entry.is_dir
            or entry.is_symlink_or_junction
            or entry.is_cloud_placeholder
        ):
            raise CleanupStateError(
                code="CLEANUP_TARGET_UNREADABLE",
                message=f"Cannot recycle '{norm.display_path}' (outcome: {entry.outcome.value}).",
                remediation="Ensure the target is a local regular file and is not locked.",
            )
        cap = self._d.recycle_probe.check_capability(norm, entry.logical_size_bytes)
        if not cap.is_recyclable:
            raise RecycleUnsupportedError(
                code=cap.reason,
                message=f"Recycle Bin refused for '{norm.display_path}': {cap.reason}.",
                remediation="Use Soft Quarantine for guaranteed reversible cleanup.",
            )
        action_id = f"act-{self._d.entropy.new_id()}"
        intent = CleanupIntent(
            action_id=action_id,
            action_group_id=group_id,
            action_type=ActionType.RECYCLE,
            state=ActionState.PENDING,
            source_path_key=norm.path_key,
            source_display_path=norm.display_path,
            dest_path="RECYCLE_BIN",
            volume_serial=entry.identity.volume_serial,
            pre_move_blake3="",
            size_bytes=entry.logical_size_bytes,
            created_at_utc=self._d.clock.now_utc_iso(),
        )
        self._d.journal_repo.insert_pending(intent)
        self._d.recycle_probe.send_to_recycle_bin(norm)
        if self._d.fs.exists(norm):
            raise CleanupStateError(
                code="RECYCLE_OUTCOME_UNVERIFIED",
                message="Source file remained present after Recycle Bin call.",
                remediation="Use Soft Quarantine instead.",
            )
        self._d.journal_repo.mark_state(
            action_id, ActionState.DONE, "RECYCLE_BIN", self._d.clock.now_utc_iso()
        )
        self._d.index_repo.delete_file_record(norm.path_key)
        final_intent = self._d.journal_repo.get_action(action_id)
        assert final_intent is not None
        return final_intent
