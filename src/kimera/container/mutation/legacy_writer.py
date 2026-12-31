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

from collections.abc import Sequence
from typing import Any

from kimera.domain.mutation import EffectSpec, MutationDeniedError
from kimera.domain.object_ref import ObjectRef

from .operation import MutationOperation, effects_equal
from .write_handlers import object_ref_from_manifest

FIXED_PROBE_POD_NAME = "kimera-netpol-probe"


class LegacyMutationWriter:
    """Execute typed writes with the unguarded cwd-scoped legacy journal semantics."""

    def __init__(
        self,
        write_handler: Any,
        journal: Any,
        namespace: str | None = None,
        legacy_exploit_type: str | None = None,
    ) -> None:
        """Configure the legacy writer with explicit write and journal ports."""
        self._write_handler = _LegacyWriteHandler(write_handler)
        self._journal = journal
        inferred_namespace = getattr(write_handler, "namespace", "")
        self._namespace = namespace if namespace is not None else str(inferred_namespace or "")
        self._legacy_exploit_type = legacy_exploit_type

    def begin_operation(
        self,
        family: str,
        effects: Sequence[EffectSpec],
        *,
        recovery: bool = False,
    ) -> MutationOperation:
        """Journal and return a fixed-slot operation without environment admission."""
        planned = tuple(effects)
        if not planned:
            raise MutationDeniedError("mutation operation declares no object effects")
        for index, effect in enumerate(planned):
            if any(effects_equal(effect, other) for other in planned[index + 1 :]):
                raise MutationDeniedError("duplicate effect slots are ambiguous")
        journal = _LegacyJournalAdapter(
            journal=self._journal,
            family=family,
            effects=planned,
            namespace=self._namespace,
            recovery=recovery,
            legacy_exploit_type=self._legacy_exploit_type,
        )
        operation_ids = [
            journal.record_intent(
                effect,
                operation_class="recovery" if recovery else "experiment",
                cleanup_of=effect.cleanup_of,
            )
            for effect in planned
        ]
        return MutationOperation(
            family=family,
            effects=planned,
            operation_ids=operation_ids,
            write_handler=self._write_handler,
            journal_store=journal,
            lock_store=None,
            budget=None,
            reserved_count=0,
            active_operation_id="",
            recovery=recovery,
            clock=None,
            run_deadline=None,
            mark_recovery_required=None,
        )

    def create_guard_infrastructure_object(
        self, manifest: dict[str, Any], *, purpose: str
    ) -> ObjectRef:
        """Create the object with legacy semantics; unguarded mode has no run state."""
        del purpose
        create = getattr(self._write_handler, "create_object", None)
        if not callable(create):
            raise MutationDeniedError("write handler does not expose object creation")
        try:
            return object_ref_from_manifest(create(manifest))
        except Exception as error:
            if getattr(error, "status", None) == 409:
                return object_ref_from_manifest(manifest)
            raise


class _LegacyWriteHandler:
    def __init__(self, delegate: Any) -> None:
        self._delegate = delegate

    def create_owned_object(self, effect: EffectSpec) -> ObjectRef:
        try:
            return _typed_result(self._delegate.create_owned_object(effect))
        except Exception as error:
            if getattr(error, "status", None) != 409:
                raise
            if effect.target.kind == "Pod" and effect.target.name == FIXED_PROBE_POD_NAME:
                self.delete_owned_object(effect)
                return _typed_result(self._delegate.create_owned_object(effect))
            return effect.target

    def delete_owned_object(self, effect: EffectSpec) -> ObjectRef:
        try:
            return _typed_result(self._delegate.delete_owned_object(effect))
        except Exception as error:
            if getattr(error, "status", None) == 404:
                return effect.target
            raise

    def create_object(self, manifest: dict[str, Any]) -> dict[str, Any]:
        created = self._delegate.create_object(manifest)
        if not isinstance(created, dict):
            raise TypeError("write handler did not return an object manifest")
        return created

    def patch_deployment(self, effect: EffectSpec) -> ObjectRef:
        return _typed_result(self._delegate.patch_deployment(effect))

    def rollback_deployment(self, effect: EffectSpec) -> ObjectRef:
        return _typed_result(self._delegate.rollback_deployment(effect))

    def patch_namespace_labels(self, effect: EffectSpec) -> ObjectRef:
        return _typed_result(self._delegate.patch_namespace_labels(effect))


def _typed_result(value: Any) -> ObjectRef:
    if not isinstance(value, ObjectRef):
        raise TypeError("write handler did not return an ObjectRef")
    return value


class _LegacyJournalAdapter:
    def __init__(
        self,
        *,
        journal: Any,
        family: str,
        effects: tuple[EffectSpec, ...],
        namespace: str,
        recovery: bool,
        legacy_exploit_type: str | None,
    ) -> None:
        self._journal = journal
        self._exploit_type = legacy_exploit_type or family
        self._effects = effects
        self._namespace = namespace
        self._recovery = recovery
        self._operation_id: Any = None
        self._failed = False

    def record_intent(
        self,
        effect: EffectSpec,
        operation_class: str,
        cleanup_of: Any = None,
    ) -> Any:
        del effect, operation_class, cleanup_of
        if self._operation_id is not None:
            return self._operation_id
        primary = self._primary_effect()
        action = "recovery" if self._recovery else "make_vulnerable"
        record_legacy = getattr(self._journal, "record_legacy_intent", None)
        if callable(record_legacy):
            self._operation_id = record_legacy(
                action,
                self._exploit_type,
                primary.target.name,
                primary.target.namespace or self._namespace,
                target_uid=primary.target.uid,
                resource_version=primary.target.resource_version,
            )
        else:
            self._operation_id = self._journal.record_intent(
                action,
                self._exploit_type,
                primary.target.name,
                primary.target.namespace or self._namespace,
                target_uid=primary.target.uid,
                resource_version=primary.target.resource_version,
            )
        return self._operation_id

    def record_applied(self, operation_id: Any, object_ref: Any = None) -> None:
        del operation_id, object_ref

    def record_failed(self, operation_id: Any, reason: str) -> None:
        del operation_id
        if self._failed or self._operation_id is None:
            return
        self._failed = True
        self._journal.record_failed(self._operation_id, reason)

    def finish_operation(self) -> None:
        if self._failed or self._operation_id is None:
            return
        self._journal.record_applied(self._operation_id, self._result_text())

    def _primary_effect(self) -> EffectSpec:
        for action in ("rollback_deployment", "patch_deployment"):
            for effect in self._effects:
                if effect.action == action:
                    return effect
        return self._effects[0]

    def _result_text(self) -> str:
        action = self._primary_effect().action
        if action in {"patch_deployment", "rollback_deployment"}:
            return "patched"
        if action == "delete_owned_object":
            return "deleted"
        return "created"
