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

from collections.abc import Callable
from pathlib import Path
from uuid import UUID

from ...domain.journal import JournalDocument, OperationRecord
from .journal_store import JournalStateError as JournalStateError
from .journal_store import JournalStore

STATE_FILE = ".kimera-state.json"

_legacy_run_ids: dict[Path, UUID] = {}


def _state_path() -> Path:
    """Return the legacy state path in the current working directory."""
    return Path.cwd() / STATE_FILE


def _legacy_store() -> JournalStore:
    path = _state_path()
    return JournalStore(path=path, run_id=_legacy_run_ids.get(path.absolute()))


def _remember_legacy_run(store: JournalStore) -> None:
    if store.active_run_id is not None:
        _legacy_run_ids[store.path.absolute()] = store.active_run_id


def load_state() -> JournalDocument:
    """Load the legacy cwd-scoped journal."""
    return _legacy_store().load_state()


def begin_run(namespace: str) -> UUID:
    """Start a legacy cwd-scoped run."""
    store = _legacy_store()
    run_id = store.begin_run(namespace)
    _remember_legacy_run(store)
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
    """Record an in-progress legacy operation before the mutating call."""
    store = _legacy_store()
    operation_id = store.record_legacy_intent(
        action,
        exploit_type,
        service,
        namespace,
        target_uid=target_uid,
        resource_version=resource_version,
        digest=digest,
    )
    _remember_legacy_run(store)
    return operation_id


def record_applied(operation_id: UUID, result: str) -> None:
    """Transition a legacy operation to applied."""
    _legacy_store().record_applied(operation_id, result)


def record_failed(operation_id: UUID, error: str) -> None:
    """Transition a legacy operation to failed."""
    _legacy_store().record_failed(operation_id, error)


def record_cleanup(operation_id: UUID, bundle_ref: str | None = None) -> None:
    """Transition a legacy operation to cleanup-verified."""
    _legacy_store().record_cleanup(operation_id, bundle_ref)


def pending_operations(namespace: str | None = None) -> list[OperationRecord]:
    """Return legacy operations that still need cleanup."""
    return _legacy_store().pending_operations(namespace)


def cleanup_matching(
    exploit_type: str,
    service: str,
    namespace: str,
    bundle_ref: str | None = None,
) -> int:
    """Transition matching legacy operations to cleanup-verified."""
    return _legacy_store().cleanup_matching(exploit_type, service, namespace, bundle_ref)


def mark_manual_recovery(run_id: UUID) -> None:
    """Flag a legacy run as requiring manual recovery."""
    _legacy_store().mark_manual_recovery(run_id)


def reconcile(observer: Callable[[OperationRecord], bool]) -> None:
    """Resolve dangling legacy operations by observation."""
    _legacy_store().reconcile(observer)
