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
from typing import Any, cast
from uuid import uuid4

from kimera.domain.mutation import (
    EffectAction,
    EffectSpec,
    MutationConflictError,
    MutationDeadlineExceededError,
    MutationDeniedError,
    MutationWriteError,
)
from kimera.domain.object_ref import ObjectRef

from .effect_validation import GuardedEffectValidator, enum_text
from .operation import MutationOperation, _OwnershipValidator
from .write_handlers import object_ref_from_manifest

_RECOVERY_PHASES = frozenset({"open", "cleaning", "recovery-required"})


class GuardedMutationWriter:
    """Authorize, reserve, serialize, journal, and execute guarded mutation effects."""

    def __init__(
        self,
        *,
        session: Any,
        journal_store: Any,
        write_handler: Any,
        lock_store: Any,
        budget: Any,
        policy: Any,
        run_state: Any,
        clock: Callable[[], datetime],
    ) -> None:
        """Configure the writer with its eight explicit collaboration ports."""
        self._session = session
        self._journal_store = journal_store
        self._write_handler = write_handler
        self._lock_store = lock_store
        self._budget = budget
        self._policy = policy
        self._run_state = run_state
        self._clock = clock
        self._ownership = _OwnershipValidator(write_handler, getattr(session, "run_id", ""))
        self._validator = GuardedEffectValidator(
            write_handler,
            run_id=getattr(session, "run_id", ""),
            namespace=self._namespace(),
        )

    @classmethod
    def for_session(cls, session: Any) -> "GuardedMutationWriter":
        """Return the writer bound to a session opened by the composition facade."""
        writer = getattr(session, "writer", None)
        if not callable(getattr(writer, "begin_operation", None)):
            raise MutationDeniedError("session does not expose a composed mutation writer")
        return cast("GuardedMutationWriter", writer)

    def begin_operation(
        self,
        family: str,
        effects: Sequence[EffectSpec],
        *,
        recovery: bool = False,
    ) -> MutationOperation:
        """Reserve and journal a complete effect plan before any API write."""
        planned = tuple(effects)
        family_name = enum_text(family)
        write_class = "recovery" if recovery else "experiment"
        self._validate_admission(family_name, recovery)
        self._authorize(write_class, family_name, recovery)
        self._validator.validate_effects(planned)
        deadline = None
        if not recovery:
            deadline = self._run_deadline()
            if self._clock() >= deadline:
                raise MutationDeadlineExceededError("run deadline has expired")
        reserved_count = len(planned) if not recovery else 0
        if reserved_count and not self._budget.reserve(reserved_count):
            raise MutationDeniedError("object-side-effect budget is exhausted")
        active_operation_id = str(uuid4())
        if not self._lock_store.acquire_active_operation(active_operation_id):
            if reserved_count:
                self._budget.release(reserved_count)
            raise MutationDeniedError("another mutation operation is active")
        try:
            operation_ids = [
                self._journal_store.record_intent(
                    effect, operation_class=write_class, cleanup_of=effect.cleanup_of
                )
                for effect in planned
            ]
        except Exception:
            self._lock_store.release_active_operation(active_operation_id)
            if reserved_count:
                self._budget.release(reserved_count)
            raise
        return MutationOperation(
            family=family_name,
            effects=planned,
            operation_ids=operation_ids,
            write_handler=self._write_handler,
            journal_store=self._journal_store,
            lock_store=self._lock_store,
            budget=self._budget if not recovery else None,
            reserved_count=reserved_count,
            active_operation_id=active_operation_id,
            recovery=recovery,
            clock=self._clock,
            run_deadline=deadline,
            mark_recovery_required=self._mark_recovery_required,
        )

    def create_guard_infrastructure_object(
        self, manifest: dict[str, Any], *, purpose: str
    ) -> ObjectRef:
        """Create guard machinery outside the experiment budget and operation journal."""
        if not purpose:
            raise MutationDeniedError("guard-infrastructure purpose is required")
        self._authorize("guard-infrastructure", None, False)
        object_ref = self._validator.manifest_ref(manifest)
        _require(
            enum_text(object_ref.scope) == "namespaced"
            and object_ref.namespace == self._namespace(),
            "guard object is outside the authorized namespace",
        )
        self._validator.validate_run_owned_manifest(manifest)
        create = getattr(self._write_handler, "create_object", None)
        if not callable(create):
            raise MutationWriteError("write handler does not expose object creation")
        try:
            object_ref = object_ref_from_manifest(create(manifest))
        except Exception as error:
            if getattr(error, "status", None) == 409:
                raise MutationConflictError("guard-infrastructure object already exists") from error
            raise MutationWriteError("guard-infrastructure object creation failed") from error
        self._run_state.track_guard_object(object_ref, purpose)
        return object_ref

    def delete_guard_infrastructure_object(
        self, object_ref: ObjectRef, *, purpose: str
    ) -> ObjectRef:
        """Delete only same-run tracked guard machinery, without budget or journal use."""
        if not purpose:
            raise MutationDeniedError("guard-infrastructure purpose is required")
        self._authorize("guard-infrastructure", None, False)
        is_tracked = getattr(self._run_state, "is_tracked_guard_object", None)
        if not callable(is_tracked) or not is_tracked(object_ref, purpose):
            raise MutationDeniedError("object is not tracked guard infrastructure for this run")
        _require(
            enum_text(object_ref.scope) == "namespaced"
            and object_ref.namespace == self._namespace(),
            "guard object is outside the authorized namespace",
        )
        target = self._live_guard_delete_target(object_ref)
        if target is None:
            self._record_guard_delete(object_ref, purpose)
            return object_ref
        effect = EffectSpec(action=EffectAction.DELETE_OWNED_OBJECT, target=target)
        delete = getattr(self._write_handler, "delete_owned_object", None)
        if not callable(delete):
            raise MutationWriteError("write handler does not expose preconditioned deletion")
        try:
            result = delete(effect)
        except Exception as error:
            raise MutationWriteError("guard-infrastructure object deletion failed") from error
        if not isinstance(result, ObjectRef):
            raise MutationWriteError("guard-infrastructure deletion returned invalid identity")
        self._record_guard_delete(object_ref, purpose)
        return result

    def _live_guard_delete_target(self, object_ref: ObjectRef) -> ObjectRef | None:
        if not object_ref.uid:
            raise MutationDeniedError("guard-infrastructure delete lacks a UID precondition")
        observable, live = self._ownership.observe_object(object_ref)
        if observable and live is None:
            return None
        if live is not None:
            metadata = live.get("metadata", {})
            if not isinstance(metadata, dict) or metadata.get("uid") != object_ref.uid:
                raise MutationDeniedError("object UID precondition does not match")
            resource_version = metadata.get("resourceVersion")
            if not isinstance(resource_version, str) or not resource_version:
                raise MutationDeniedError("live object lacks a resourceVersion precondition")
            return object_ref.model_copy(update={"resource_version": resource_version})
        return object_ref

    def _record_guard_delete(self, object_ref: ObjectRef, purpose: str) -> None:
        untrack = getattr(self._run_state, "untrack_guard_object", None)
        if not callable(untrack):
            raise MutationWriteError("run state cannot record guard-infrastructure deletion")
        try:
            untrack(object_ref, purpose)
        except Exception as error:
            raise MutationWriteError("guard-infrastructure deletion was not recorded") from error

    def _validate_admission(self, family: str, recovery: bool) -> None:
        phase = enum_text(getattr(self._session, "phase", ""))
        admitted = phase in _RECOVERY_PHASES if recovery else phase == "open"
        _require(admitted, "run phase does not admit the write class")
        family_values: Any = getattr(self._session, "mutation_families", frozenset())
        families = {enum_text(item) for item in family_values}
        _require(family in families, "mutation family is absent from the environment profile")

    def _authorize(self, write_class: str, family: str | None, recovery: bool) -> None:
        authorize = getattr(self._policy, "authorize", None)
        if not callable(authorize):
            raise MutationDeniedError("local mutation policy port is unavailable")
        result = authorize(write_class, family=family, recovery=recovery)
        if result is False or getattr(result, "allowed", True) is False:
            reason = getattr(result, "reason", "local mutation policy denied the operation")
            raise MutationDeniedError(str(reason))

    def _run_deadline(self) -> datetime:
        deadline = getattr(self._session, "run_deadline", None)
        deadline = deadline or getattr(self._session, "deadline", None)
        if not isinstance(deadline, datetime):
            raise MutationDeniedError("run deadline is unavailable")
        return deadline

    def _mark_recovery_required(self, reason: str) -> None:
        mark = getattr(self._lock_store, "mark_recovery_required", None)
        if callable(mark):
            mark(reason)
        else:
            transition = getattr(self._lock_store, "transition", None)
            if callable(transition):
                transition("recovery-required", reason)

    def _namespace(self) -> str:
        return str(getattr(self._session, "namespace", ""))


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise MutationDeniedError(message)
