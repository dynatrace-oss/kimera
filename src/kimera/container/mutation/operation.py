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

from collections.abc import Callable, Sequence
from datetime import datetime
from typing import Any
from uuid import UUID

from kimera.domain.mutation import (
    EffectSpec,
    MutationConflictError,
    MutationDeadlineExceededError,
    MutationDeniedError,
    MutationWriteError,
)
from kimera.domain.object_ref import ObjectRef

_PENDING = "pending"
_APPLIED = "applied"
_FAILED = "failed"
MANAGED_BY_LABEL = "app.kubernetes.io/managed-by"
RUN_ID_LABEL = "kimera.io/run-id"


def effects_equal(left: EffectSpec, right: EffectSpec) -> bool:
    """Compare two effect tokens by their complete declared content."""
    return left == right


class _OwnershipValidator:
    """Validate object ownership and identity immediately before operation admission."""

    def __init__(self, write_handler: Any, run_id: Any) -> None:
        self._write_handler = write_handler
        self._run_id = str(run_id)

    def validate_delete(self, effect: EffectSpec, namespace: str) -> None:
        target = effect.target
        _require(
            target.kind != "Event" and str(target.scope) == "namespaced",
            "only namespaced run-owned objects may be deleted",
        )
        _require(target.namespace == namespace, "delete target is outside the namespace")
        observable, live = self.observe_object(target)
        if live is not None:
            metadata = live.get("metadata", {})
            labels = metadata.get("labels", {}) if isinstance(metadata, dict) else {}
            self.validate_run_labels(labels, "delete target")
            self.validate_observed_identity(target, metadata)
            return
        _require(not observable, "delete target is absent")
        _require(
            effect.cleanup_of is not None and bool(target.uid and target.resource_version),
            "run ownership and delete preconditions cannot be proven",
        )

    def validate_run_labels(self, labels: Any, subject: str) -> None:
        _require(
            isinstance(labels, dict) and labels.get(MANAGED_BY_LABEL) == "kimera",
            f"{subject} lacks the kimera managed-by label",
        )
        _require(
            str(labels.get(RUN_ID_LABEL, "")) == self._run_id,
            f"{subject} lacks the current run identity label",
        )

    def validate_observed_identity(self, target: ObjectRef, metadata: Any) -> None:
        _require(isinstance(metadata, dict), "object metadata is malformed")
        if target.uid:
            _require(metadata.get("uid") == target.uid, "object UID precondition does not match")
        if target.resource_version:
            _require(
                metadata.get("resourceVersion") == target.resource_version,
                "object resourceVersion precondition does not match",
            )

    def observe_object(self, target: ObjectRef) -> tuple[bool, dict[str, Any] | None]:
        get_object = getattr(self._write_handler, "get_object", None)
        if not callable(get_object):
            return False, None
        try:
            value = get_object(target)
        except Exception as error:
            raise MutationDeniedError("ownership observation failed") from error
        if value is not None and not isinstance(value, dict):
            raise MutationDeniedError("ownership observation was not JSON-shaped")
        return True, value


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise MutationDeniedError(message)


class OperationSlot:
    """Mutable execution state for one declared object side effect."""

    def __init__(self, effect: EffectSpec, operation_id: Any) -> None:
        """Bind one effect token to its durable journal operation identifier."""
        self.effect = effect
        self.operation_id = operation_id
        self.state = _PENDING


class MutationOperation:
    """Consume fixed effect slots and transition each slot's journal outcome."""

    def __init__(
        self,
        *,
        family: str,
        effects: Sequence[EffectSpec],
        operation_ids: Sequence[Any],
        write_handler: Any,
        journal_store: Any,
        lock_store: Any | None,
        budget: Any | None,
        reserved_count: int,
        active_operation_id: str,
        recovery: bool,
        clock: Callable[[], datetime] | None,
        run_deadline: datetime | None,
        mark_recovery_required: Callable[[str], None] | None,
    ) -> None:
        """Configure the composite operation with explicitly supplied ports."""
        if len(effects) != len(operation_ids):
            raise ValueError("effects and journal operation identifiers differ in length")
        self.family = family
        self._slots = [
            OperationSlot(effect, operation_id)
            for effect, operation_id in zip(effects, operation_ids, strict=True)
        ]
        self._write_handler = write_handler
        self._journal_store = journal_store
        self._lock_store = lock_store
        self._budget = budget
        self._reserved_count = reserved_count
        self._active_operation_id = active_operation_id
        self._recovery = recovery
        self._clock = clock
        self._run_deadline = run_deadline
        self._mark_recovery_required = mark_recovery_required
        self._write_attempted = False
        self._terminal_write_failure = False
        self._closed = False
        self._lock_released = False
        self._budget_released = False

    def create_owned_object(self, effect: EffectSpec) -> ObjectRef:
        """Execute one declared create slot."""
        return self._execute("create_owned_object", effect)

    def patch_deployment(self, effect: EffectSpec) -> ObjectRef:
        """Execute one declared Deployment patch slot."""
        return self._execute("patch_deployment", effect)

    def rollback_deployment(self, effect: EffectSpec) -> ObjectRef:
        """Execute one declared Deployment rollback slot."""
        return self._execute("rollback_deployment", effect)

    def patch_namespace_labels(self, effect: EffectSpec) -> ObjectRef:
        """Execute one declared Namespace label patch slot."""
        return self._execute("patch_namespace_labels", effect)

    def delete_owned_object(self, effect: EffectSpec) -> ObjectRef:
        """Execute one declared preconditioned delete slot."""
        return self._execute("delete_owned_object", effect)

    def operation_id_for(self, effect: EffectSpec) -> UUID:
        """Return the durable journal operation identifier for one declared effect."""
        matches = [slot for slot in self._slots if effects_equal(slot.effect, effect)]
        if len(matches) != 1:
            raise MutationDeniedError("effect token does not exactly match one declared slot")
        operation_id = matches[0].operation_id
        if isinstance(operation_id, UUID):
            return operation_id
        try:
            return UUID(str(operation_id))
        except (TypeError, ValueError) as error:
            raise MutationWriteError("journal operation identifier is not a UUID") from error

    def complete(self) -> None:
        """Close unwritten slots and release serialization for a finished operation."""
        if self._closed:
            return
        self._close_unwritten_slots("not-attempted")
        if not self._write_attempted:
            self._release_budget()
        self._closed = True
        self._release_active_operation()
        finish = getattr(self._journal_store, "finish_operation", None)
        if callable(finish) and all(slot.state == _APPLIED for slot in self._slots):
            finish()

    def abort(self, reason: str | None = None) -> None:
        """Abort before completion, refunding the reservation only before any write."""
        if self._closed:
            return
        self._close_unwritten_slots(reason or "aborted-before-write")
        if not self._write_attempted:
            self._release_budget()
        self._closed = True
        self._release_active_operation()

    def _execute(self, action: str, effect: EffectSpec) -> ObjectRef:
        if self._closed or self._terminal_write_failure:
            raise MutationDeniedError("mutation operation is no longer writable")
        slot = self._match_slot(action, effect)
        if self._experiment_deadline_expired():
            self._fail_slot(slot, "run-deadline-exceeded")
            self._terminalize(recovery_required=True)
            raise MutationDeadlineExceededError("run deadline expired before object write")

        self._write_attempted = True
        try:
            write = getattr(self._write_handler, action)
            result = write(effect)
            if not isinstance(result, ObjectRef):
                raise TypeError("write handler did not return an ObjectRef")
        except Exception as error:
            conflict = getattr(error, "status", None) == 409 or isinstance(
                error, MutationConflictError
            )
            self._fail_slot(slot, "api-conflict" if conflict else "api-write-failed")
            recovery_required = not conflict or any(
                candidate.state == _APPLIED for candidate in self._slots
            )
            self._terminalize(recovery_required=recovery_required)
            if conflict:
                raise MutationConflictError(
                    "object write conflicted with an existing object"
                ) from error
            raise MutationWriteError("object write failed") from error

        slot.state = _APPLIED
        try:
            self._journal_store.record_applied(slot.operation_id, object_ref=result)
        except Exception as error:
            self._terminalize(recovery_required=True)
            raise MutationWriteError("object write outcome could not be journaled") from error
        return result

    def _match_slot(self, action: str, effect: EffectSpec) -> OperationSlot:
        candidates = [slot for slot in self._slots if slot.effect.action == action]
        if not candidates:
            raise MutationDeniedError("effect action was not declared for this operation")
        matches = [slot for slot in candidates if effects_equal(slot.effect, effect)]
        if len(matches) != 1:
            raise MutationDeniedError("effect token does not exactly match one declared slot")
        slot = matches[0]
        if slot.state != _PENDING:
            raise MutationDeniedError("effect token has already been consumed")
        return slot

    def _experiment_deadline_expired(self) -> bool:
        if self._recovery or self._clock is None or self._run_deadline is None:
            return False
        return bool(self._clock() >= self._run_deadline)

    def _terminalize(self, *, recovery_required: bool) -> None:
        self._terminal_write_failure = True
        self._closed = True
        if recovery_required and self._mark_recovery_required is not None:
            self._mark_recovery_required("object-write-incomplete")
        self._release_active_operation()
        self._close_unwritten_slots("not-attempted")

    def _close_unwritten_slots(self, reason: str) -> None:
        for slot in self._slots:
            if slot.state == _PENDING:
                self._fail_slot(slot, reason)

    def _fail_slot(self, slot: OperationSlot, reason: str) -> None:
        slot.state = _FAILED
        self._journal_store.record_failed(slot.operation_id, reason)

    def _release_budget(self) -> None:
        if self._budget_released or self._budget is None or self._reserved_count == 0:
            return
        self._budget.release(self._reserved_count)
        self._budget_released = True

    def _release_active_operation(self) -> None:
        if self._lock_released or self._lock_store is None:
            return
        self._lock_store.release_active_operation(self._active_operation_id)
        self._lock_released = True
