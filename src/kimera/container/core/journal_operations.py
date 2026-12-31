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

from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID, uuid4

from ...domain.journal import (
    JournalDocument,
    OperationClass,
    OperationRecord,
    OperationState,
)
from ...domain.object_ref import ObjectRef
from .journal_migrations import legacy_object_ref


class EffectLike(Protocol):
    """Structural type for the effect fields an operation record is built from."""

    action: str
    target: ObjectRef
    cleanup_of: UUID | str | None


def build_typed_operation(
    *,
    effect: EffectLike,
    run_id: UUID,
    operation_class: str | OperationClass,
    cleanup_of: UUID | str | None,
) -> OperationRecord:
    """Build one validated in-progress operation for a typed effect."""
    require_new_operation_identity(effect.target)
    linked_operation = cleanup_of if cleanup_of is not None else effect.cleanup_of
    return OperationRecord(
        operation_id=uuid4(),
        run_id=run_id,
        action=effect.action,
        exploit_type=effect.action,
        target=effect.target,
        operation_class=OperationClass(operation_class),
        cleanup_of=coerce_uuid(linked_operation),
        state=OperationState.IN_PROGRESS,
        intent_at=datetime.now(tz=UTC),
    )


def build_legacy_operation(
    *,
    action: str,
    exploit_type: str,
    service: str,
    namespace: str,
    run_id: UUID,
    target_uid: str | None,
    resource_version: str | None,
    digest: str | None,
) -> OperationRecord:
    """Build one in-progress operation in the cwd-era compatibility shape."""
    return OperationRecord(
        operation_id=uuid4(),
        run_id=run_id,
        action=action,
        exploit_type=exploit_type,
        target=legacy_object_ref(
            exploit_type,
            service,
            namespace,
            target_uid=target_uid,
            resource_version=resource_version,
        ),
        operation_class=OperationClass.EXPERIMENT,
        state=OperationState.IN_PROGRESS,
        digest=digest,
        intent_at=datetime.now(tz=UTC),
    )


def coerce_uuid(value: UUID | str | None) -> UUID | None:
    """Coerce an optional operation reference to a UUID."""
    if value is None:
        return None
    return coerce_uuid_required(value)


def coerce_uuid_required(value: UUID | str) -> UUID:
    """Coerce a required operation or run identifier to a UUID."""
    return value if isinstance(value, UUID) else UUID(str(value))


def require_new_operation_identity(target: ObjectRef) -> None:
    """Require the identity fields every new v3 operation must carry."""
    missing = list(target.missing_identity_fields)
    if missing:
        raise ValueError(f"operation target identity is incomplete: {', '.join(missing)}")


def transition_operation(
    document: JournalDocument,
    operation_id: UUID,
    state: OperationState,
    **updates: object,
) -> JournalDocument:
    """Return a document with one operation transitioned immutably."""
    for index, operation in enumerate(document.operations):
        if operation.operation_id != operation_id:
            continue
        updated = operation.model_copy(update={"state": state, **updates})
        operations = (*document.operations[:index], updated, *document.operations[index + 1 :])
        return document.model_copy(update={"operations": operations})
    raise KeyError(f"unknown operation: {operation_id}")
