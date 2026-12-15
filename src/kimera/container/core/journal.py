# Copyright 2025 Dynatrace LLC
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
from contextvars import ContextVar
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4, uuid5

from pydantic import ValidationError

from ...domain.journal import (
    JournalDocument,
    OperationRecord,
    OperationState,
    RunRecord,
)

STATE_FILE = ".kimera-state.json"

_MAX_OPERATIONS = 1000
_MAX_BYTES = 1 * 1024 * 1024
_V1_NAMESPACE = UUID("3f7a6e5c-4d4a-4c9e-9f6d-000000000000")
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)

_current_run: ContextVar[UUID | None] = ContextVar("kimera_run_id", default=None)


def _state_path() -> Path:
    """Return path to the state file in the current working directory."""
    return Path.cwd() / STATE_FILE


def load_state() -> JournalDocument:
    """Load the journal, migrating a v1 flat file into the v2 shape."""
    path = _state_path()
    if not path.exists():
        return JournalDocument()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return _parse(data)
    except (json.JSONDecodeError, OSError, ValidationError):
        return JournalDocument()


def begin_run(namespace: str) -> UUID:
    """Start a run and make it the ambient run for subsequent records."""
    run_id = uuid4()
    _current_run.set(run_id)
    doc = load_state()
    run = RunRecord(run_id=run_id, namespace=namespace, started_at=datetime.now(tz=UTC))
    _save(doc.model_copy(update={"runs": (*doc.runs, run)}))
    return run_id


def record_intent(
    action: str,
    exploit_type: str,
    service: str,
    namespace: str,
    *,
    target_uid: str | None = None,
    resource_version: str | None = None,
    digest: str | None = None,
) -> UUID:
    """Record an ``intended`` operation before the mutating call."""
    doc = load_state()
    run_id = _current_run.get()
    if run_id is None or not any(run.run_id == run_id for run in doc.runs):
        run_id = uuid4()
        _current_run.set(run_id)
        run = RunRecord(run_id=run_id, namespace=namespace, started_at=datetime.now(tz=UTC))
        doc = doc.model_copy(update={"runs": (*doc.runs, run)})
    operation = OperationRecord(
        operation_id=uuid4(),
        run_id=run_id,
        action=action,
        exploit_type=exploit_type,
        service=service,
        namespace=namespace,
        state=OperationState.INTENDED,
        target_uid=target_uid,
        resource_version=resource_version,
        digest=digest,
        intent_at=datetime.now(tz=UTC),
    )
    if len(doc.operations) >= _MAX_OPERATIONS:
        raise ValueError("journal is full")
    _save(doc.model_copy(update={"operations": (*doc.operations, operation)}))
    return operation.operation_id


def record_applied(operation_id: UUID, result: str) -> None:
    """Transition an operation to ``applied`` with its result handle."""
    doc = load_state()
    _save(
        _transition(
            doc,
            operation_id,
            OperationState.APPLIED,
            applied_at=datetime.now(tz=UTC),
            result=result,
        )
    )


def record_failed(operation_id: UUID, error: str) -> None:
    """Transition an operation to ``failed`` with its error."""
    doc = load_state()
    _save(
        _transition(
            doc, operation_id, OperationState.FAILED, failed_at=datetime.now(tz=UTC), result=error
        )
    )


def record_cleanup(operation_id: UUID, bundle_ref: str | None = None) -> None:
    """Transition an operation to ``cleanup_verified``, retaining it."""
    doc = load_state()
    _save(
        _transition(
            doc,
            operation_id,
            OperationState.CLEANUP_VERIFIED,
            verified_at=datetime.now(tz=UTC),
            bundle_ref=bundle_ref,
        )
    )


def pending_operations(namespace: str | None = None) -> list[OperationRecord]:
    """Return operations that still need cleanup."""
    doc = load_state()
    ops = [
        op for op in doc.operations if op.state in (OperationState.INTENDED, OperationState.APPLIED)
    ]
    if namespace:
        ops = [op for op in ops if op.namespace == namespace]
    return ops


def cleanup_matching(
    exploit_type: str,
    service: str,
    namespace: str,
    bundle_ref: str | None = None,
) -> int:
    """Transition matching pending operations to ``cleanup_verified``."""
    doc = load_state()
    count = 0
    for op in doc.operations:
        if (
            op.state in (OperationState.INTENDED, OperationState.APPLIED)
            and op.exploit_type == exploit_type
            and op.service == service
            and op.namespace == namespace
        ):
            doc = _transition(
                doc,
                op.operation_id,
                OperationState.CLEANUP_VERIFIED,
                verified_at=datetime.now(tz=UTC),
                bundle_ref=bundle_ref,
            )
            count += 1
    if count:
        _save(doc)
    return count


def mark_manual_recovery(run_id: UUID) -> None:
    """Flag a run as requiring manual recovery."""
    doc = load_state()
    for index, run in enumerate(doc.runs):
        if run.run_id != run_id:
            continue
        updated = run.model_copy(update={"manual_recovery": True})
        _save(doc.model_copy(update={"runs": (*doc.runs[:index], updated, *doc.runs[index + 1 :])}))
        return
    raise KeyError(f"unknown run: {run_id}")


def reconcile(observer: Callable[[OperationRecord], bool]) -> None:
    """Resolve dangling ``intended`` operations by observation, never replay."""
    doc = load_state()
    for op in doc.operations:
        if op.state is not OperationState.INTENDED:
            continue
        if observer(op):
            doc = _transition(
                doc, op.operation_id, OperationState.APPLIED, applied_at=datetime.now(tz=UTC)
            )
        else:
            doc = _transition(
                doc, op.operation_id, OperationState.FAILED, failed_at=datetime.now(tz=UTC)
            )
    _save(doc)


def _parse(data: object) -> JournalDocument:
    if not isinstance(data, dict):
        return JournalDocument()
    if data.get("version") == 2:
        return JournalDocument.model_validate(data)
    return _migrate_v1(data)


def _migrate_v1(data: dict[str, object]) -> JournalDocument:
    runs: list[RunRecord] = []
    operations: list[OperationRecord] = []
    raw_operations = data.get("operations", [])
    if not isinstance(raw_operations, list):
        return JournalDocument()
    for raw in raw_operations:
        if not isinstance(raw, dict):
            continue
        operation_id = uuid5(
            _V1_NAMESPACE,
            ":".join(
                str(raw.get(k, ""))
                for k in ("action", "exploit_type", "service", "namespace", "timestamp")
            ),
        )
        run_id = uuid5(_V1_NAMESPACE, f"run:{operation_id}")
        started_at = _v1_timestamp(raw.get("timestamp"))
        namespace = str(raw.get("namespace", ""))
        runs.append(RunRecord(run_id=run_id, namespace=namespace, started_at=started_at))
        operations.append(
            OperationRecord(
                operation_id=operation_id,
                run_id=run_id,
                action=str(raw.get("action", "")),
                exploit_type=str(raw.get("exploit_type", "")),
                service=str(raw.get("service", "")),
                namespace=namespace,
                state=OperationState.APPLIED,
                applied_at=started_at,
            )
        )
    return JournalDocument(version=2, runs=tuple(runs), operations=tuple(operations))


def _v1_timestamp(value: object) -> datetime:
    if not isinstance(value, str):
        return _EPOCH
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return _EPOCH


def _transition(
    doc: JournalDocument,
    operation_id: UUID,
    state: OperationState,
    **updates: object,
) -> JournalDocument:
    for index, op in enumerate(doc.operations):
        if op.operation_id != operation_id:
            continue
        updated = op.model_copy(update={"state": state, **updates})
        operations = (*doc.operations[:index], updated, *doc.operations[index + 1 :])
        return doc.model_copy(update={"operations": operations})
    raise KeyError(f"unknown operation: {operation_id}")


def _save(doc: JournalDocument) -> None:
    payload = json.dumps(doc.model_dump(mode="json"), indent=2) + "\n"
    if len(payload.encode("utf-8")) > _MAX_BYTES:
        raise ValueError("journal exceeds size limit")
    path = _state_path()
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(payload, encoding="utf-8")
    os.replace(tmp, path)
