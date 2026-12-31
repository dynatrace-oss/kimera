# Copyright 2026 Dynatrace LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import json
import os
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

from pydantic import ValidationError

from ...domain.journal import (
    JournalDocument,
    OperationClass,
    OperationRecord,
    OperationState,
    RunRecord,
)
from ...domain.object_ref import ObjectRef
from .journal_migrations import migrate_journal_data, write_text_atomic
from .journal_operations import (
    EffectLike,
    build_legacy_operation,
    build_typed_operation,
    coerce_uuid_required,
    transition_operation,
)

_MAX_OPERATIONS = 1000
_MAX_BYTES = 1024 * 1024


class JournalStateError(Exception):
    """A strict journal file could not be read or validated."""


class JournalStore:
    """Path-explicit atomic journal store."""

    def __init__(
        self,
        *,
        path: Path,
        strict: bool = False,
        run_id: UUID | None = None,
    ) -> None:
        """Configure the store for one journal path."""
        self.path = path
        self.strict = strict
        self._active_run_id = run_id

    @property
    def active_run_id(self) -> UUID | None:
        """Return the explicitly selected run for this store instance."""
        return self._active_run_id

    def load_state(self) -> JournalDocument:
        """Load v3 state, or migrate v1/v2 in memory without modifying the file."""
        if not self.path.exists():
            return JournalDocument()
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return migrate_journal_data(data)
        except (json.JSONDecodeError, OSError, TypeError, ValueError, ValidationError) as exc:
            if self.strict:
                raise JournalStateError(f"invalid journal state: {self.path}") from exc
            self._set_aside_unreadable()
            return JournalDocument()

    def _set_aside_unreadable(self) -> None:
        # Keep the unreadable file so the next save cannot overwrite its records.
        try:
            os.replace(self.path, self.path.with_name(self.path.name + ".corrupt"))
        except OSError:
            pass

    def begin_run(self, namespace: str, run_id: UUID | None = None) -> UUID:
        """Start or reselect a run for operations written through this store."""
        selected_run_id = run_id or uuid4()
        document = self.load_state()
        if not any(run.run_id == selected_run_id for run in document.runs):
            run = RunRecord(
                run_id=selected_run_id,
                namespace=namespace,
                started_at=datetime.now(tz=UTC),
            )
            document = document.model_copy(update={"runs": (*document.runs, run)})
            self._save(document)
        self._active_run_id = selected_run_id
        return selected_run_id

    def record_intent(
        self,
        effect: EffectLike,
        operation_class: str | OperationClass,
        cleanup_of: UUID | str | None = None,
    ) -> UUID:
        """Durably record one typed in-progress operation intent."""
        document = self.load_state()
        run_id = self._require_active_run(document)
        operation = build_typed_operation(
            effect=effect,
            run_id=run_id,
            operation_class=operation_class,
            cleanup_of=cleanup_of,
        )
        self._append_operation(document, operation)
        return operation.operation_id

    def record_legacy_intent(
        self,
        action: str,
        exploit_type: str,
        service: str,
        namespace: str,
        *,
        target_uid: str | None = None,
        resource_version: str | None = None,
        digest: str | None = None,
    ) -> UUID:
        """Record the cwd-era operation shape through the compatibility path."""
        document = self.load_state()
        document, run_id = self._legacy_run(document, namespace)
        operation = build_legacy_operation(
            action=action,
            exploit_type=exploit_type,
            service=service,
            namespace=namespace,
            run_id=run_id,
            target_uid=target_uid,
            resource_version=resource_version,
            digest=digest,
        )
        self._append_operation(document, operation)
        return operation.operation_id

    def record_applied(
        self,
        operation_id: UUID | str,
        result: str | ObjectRef | None = None,
        *,
        object_ref: ObjectRef | None = None,
    ) -> None:
        """Transition an operation to applied, completing object identity when supplied."""
        completed_ref = object_ref
        result_handle = result
        if completed_ref is None and isinstance(result, ObjectRef):
            completed_ref = result
            result_handle = None
        updates: dict[str, object] = {
            "applied_at": datetime.now(tz=UTC),
        }
        if isinstance(result_handle, str):
            updates["result"] = result_handle
        if completed_ref is not None:
            updates["target"] = completed_ref
        document = self.load_state()
        self._save(
            transition_operation(
                document,
                coerce_uuid_required(operation_id),
                OperationState.APPLIED,
                **updates,
            )
        )

    def record_failed(self, operation_id: UUID | str, error: str) -> None:
        """Transition an operation to failed with its error."""
        document = self.load_state()
        self._save(
            transition_operation(
                document,
                coerce_uuid_required(operation_id),
                OperationState.FAILED,
                failed_at=datetime.now(tz=UTC),
                result=error,
            )
        )

    def record_cleanup(self, operation_id: UUID | str, bundle_ref: str | None = None) -> None:
        """Transition an operation to cleanup-verified, retaining its evidence."""
        document = self.load_state()
        self._save(
            transition_operation(
                document,
                coerce_uuid_required(operation_id),
                OperationState.CLEANUP_VERIFIED,
                verified_at=datetime.now(tz=UTC),
                bundle_ref=bundle_ref,
            )
        )

    def pending_operations(self, namespace: str | None = None) -> list[OperationRecord]:
        """Return operations that still need recovery or cleanup verification."""
        document = self.load_state()
        operations = [
            operation
            for operation in document.operations
            if operation.state in (OperationState.IN_PROGRESS, OperationState.APPLIED)
        ]
        if namespace:
            operations = [
                operation for operation in operations if operation.target.namespace == namespace
            ]
        return operations

    def cleanup_matching(
        self,
        exploit_type: str,
        service: str,
        namespace: str,
        bundle_ref: str | None = None,
    ) -> int:
        """Transition matching legacy pending operations to cleanup-verified."""
        document = self.load_state()
        count = 0
        for operation in document.operations:
            if (
                operation.state in (OperationState.IN_PROGRESS, OperationState.APPLIED)
                and operation.exploit_type == exploit_type
                and operation.service == service
                and operation.target.namespace == namespace
            ):
                document = transition_operation(
                    document,
                    operation.operation_id,
                    OperationState.CLEANUP_VERIFIED,
                    verified_at=datetime.now(tz=UTC),
                    bundle_ref=bundle_ref,
                )
                count += 1
        if count:
            self._save(document)
        return count

    def mark_manual_recovery(self, run_id: UUID | str) -> None:
        """Flag a run as requiring manual recovery."""
        document = self.load_state()
        expected_run_id = coerce_uuid_required(run_id)
        for index, run in enumerate(document.runs):
            if run.run_id != expected_run_id:
                continue
            updated = run.model_copy(update={"manual_recovery": True})
            runs = (*document.runs[:index], updated, *document.runs[index + 1 :])
            self._save(document.model_copy(update={"runs": runs}))
            return
        raise KeyError(f"unknown run: {run_id}")

    def reconcile(self, observer: Callable[[OperationRecord], bool]) -> None:
        """Resolve dangling in-progress operations by observation, never replay."""
        document = self.load_state()
        for operation in document.operations:
            if operation.state is not OperationState.IN_PROGRESS:
                continue
            state = OperationState.APPLIED if observer(operation) else OperationState.FAILED
            timestamp_field = "applied_at" if state is OperationState.APPLIED else "failed_at"
            document = transition_operation(
                document,
                operation.operation_id,
                state,
                **{timestamp_field: datetime.now(tz=UTC)},
            )
        self._save(document)

    def _require_active_run(self, document: JournalDocument) -> UUID:
        if self._active_run_id is not None and any(
            run.run_id == self._active_run_id for run in document.runs
        ):
            return self._active_run_id
        raise ValueError("an explicit run is required before recording typed intents")

    def _legacy_run(
        self, document: JournalDocument, namespace: str
    ) -> tuple[JournalDocument, UUID]:
        if self._active_run_id is not None and any(
            run.run_id == self._active_run_id for run in document.runs
        ):
            return document, self._active_run_id
        run_id = uuid4()
        run = RunRecord(run_id=run_id, namespace=namespace, started_at=datetime.now(tz=UTC))
        self._active_run_id = run_id
        return document.model_copy(update={"runs": (*document.runs, run)}), run_id

    def _append_operation(self, document: JournalDocument, operation: OperationRecord) -> None:
        if len(document.operations) >= _MAX_OPERATIONS:
            document = _without_settled(document)
        if len(document.operations) >= _MAX_OPERATIONS:
            raise ValueError("journal is full")
        self._save(document.model_copy(update={"operations": (*document.operations, operation)}))

    def _save(self, document: JournalDocument) -> None:
        payload = json.dumps(document.model_dump(mode="json"), indent=2) + "\n"
        if len(payload.encode("utf-8")) > _MAX_BYTES:
            raise ValueError("journal exceeds size limit")
        write_text_atomic(self.path, payload)


def _without_settled(document: JournalDocument) -> JournalDocument:
    """Drop terminal operations that no other operation names in cleanup_of."""
    referenced = {op.cleanup_of for op in document.operations if op.cleanup_of is not None}
    terminal = (OperationState.FAILED, OperationState.CLEANUP_VERIFIED)
    kept = tuple(
        op
        for op in document.operations
        if op.state not in terminal or op.operation_id in referenced
    )
    return document.model_copy(update={"operations": kept})
