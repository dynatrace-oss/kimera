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

from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from .cleanup_verifier import verify_cleanup
from .manual_recovery import complete_manual_recovery
from .measurements import determined_measurement_evidence
from .object_state import (
    coerce_object_reference,
    complete_identity,
    deduplicate_references,
    reference_dict,
)
from .operation_state import initial_pending_ids, operation_ref, outcome_value
from .recovery_models import ObservationOutcome, ObservationReconciliation, RecoveryResult
from .recovery_operations import deployment_convergence, reconcile_operations
from .run_documents import (
    baseline_from_document,
    mark_operations_cleanup_verified,
    read_consistent_documents,
    transition_closed_and_delete,
)
from .state_store import StateIntegrityError
from .utc_format import format_utc_instant

__all__ = [
    "ObservationOutcome",
    "ObservationReconciliation",
    "RecoveryResult",
    "complete_manual_recovery",
    "reconcile_in_progress_operations",
    "recover_run",
]


def reconcile_in_progress_operations(
    *,
    journal_store: Any,
    observer: Callable[[Any], ObservationOutcome | bool],
) -> ObservationReconciliation:
    """Resolve in-progress operations through the supplied observer, never by replay."""
    undetermined: list[Any] = []
    for operation in journal_store.pending_operations():
        if outcome_value(getattr(operation, "state", None)) != "in_progress":
            continue
        outcome = observer(operation)
        if outcome is True or outcome == ObservationOutcome.OBSERVED:
            journal_store.record_applied(operation.operation_id, object_ref=operation.target)
        elif outcome is False or outcome == ObservationOutcome.ABSENT:
            record_failed = getattr(journal_store, "record_failed", None)
            if callable(record_failed):
                record_failed(operation.operation_id, "observed object absence")
            else:
                undetermined.append(operation)
        else:
            undetermined.append(operation)
    return ObservationReconciliation(
        cleanup_complete=not journal_store.pending_operations(),
        undetermined_operations=tuple(undetermined),
    )


def recover_run(
    *,
    lock_store: Any,
    state_root: Path,
    cluster: Any,
    now: datetime,
    post_cleanup_measurement_runner: Callable[[], dict[str, dict[str, Any]]],
) -> RecoveryResult:
    """Reconcile one locked run by observation, then verify before lock deletion."""
    evaluated_at = format_utc_instant(now)
    try:
        lock = lock_store.read()
    except Exception as e:
        return _failed_without_lock("lock-read-failed", evaluated_at, str(e))
    if lock is None:
        return _failed_without_lock("recovery-required", evaluated_at, "run lock is absent")

    try:
        documents = read_consistent_documents(
            lock_store,
            Path(state_root),
            lock,
            evaluate_approval_state=False,
        )
    except (OSError, ValueError, KeyError, StateIntegrityError):
        return RecoveryResult(
            run_id=lock.run_id,
            closed=False,
            state="recovery-required",
            manual_recovery_required=True,
            pending_operation_ids=initial_pending_ids([], lock.active_operation_id),
            failed_checks=("local_state_consistency",),
            local_state_consistent=False,
            evaluated_at=evaluated_at,
        )

    journal = documents["journal.json"]
    baseline_document = documents["baseline.json"]
    raw_operations = journal.get("operations")
    operations: list[dict[str, Any]] = []
    if isinstance(raw_operations, list):
        operations = [operation for operation in raw_operations if isinstance(operation, dict)]
    initial_pending = initial_pending_ids(operations, lock.active_operation_id)
    object_refs = [coerce_object_reference(operation_ref(operation)) for operation in operations]
    incomplete = [reference for reference in object_refs if not complete_identity(reference)]
    if incomplete:
        return RecoveryResult(
            run_id=lock.run_id,
            closed=False,
            state="recovery-required",
            manual_recovery_required=True,
            residual_objects=tuple(incomplete),
            pending_operation_ids=initial_pending,
            failed_checks=("operation_identity",),
            evaluated_at=evaluated_at,
        )

    if lock.phase == "open":
        try:
            current = lock_store.read()
            if current is None:
                raise ValueError("run lock disappeared during recovery")
            lock = lock_store.compare_and_swap(current.resource_version, phase="recovery-required")
        except Exception:
            return RecoveryResult(
                run_id=lock.run_id,
                closed=False,
                state="recovery-required",
                manual_recovery_required=True,
                pending_operation_ids=initial_pending,
                failed_checks=("lock_transition",),
                evaluated_at=evaluated_at,
            )

    try:
        initial_live_objects = list(cluster.list_objects(lock_store.namespace))
    except Exception:
        return RecoveryResult(
            run_id=lock.run_id,
            closed=False,
            state="recovery-required",
            manual_recovery_required=True,
            pending_operation_ids=initial_pending,
            failed_checks=("inventory_observation",),
            evaluated_at=evaluated_at,
        )

    try:
        baseline = baseline_from_document(baseline_document, lock_store.namespace)
        reconciliation = reconcile_operations(
            cluster=cluster,
            operations=operations,
            initial_live_objects=initial_live_objects,
            baseline=baseline,
            run_id=lock.run_id,
            lock_name=lock_store.name,
        )
    except ValueError:
        return RecoveryResult(
            run_id=lock.run_id,
            closed=False,
            state="recovery-required",
            manual_recovery_required=True,
            pending_operation_ids=initial_pending,
            failed_checks=("recovery_observation",),
            evaluated_at=evaluated_at,
        )

    baseline_measurements = (
        determined_measurement_evidence(baseline_document.get("measurements")) or {}
    )
    try:
        post_cleanup_measurements = (
            determined_measurement_evidence(post_cleanup_measurement_runner()) or {}
        )
    except Exception:
        post_cleanup_measurements = {}

    unresolved = set(reconciliation["unresolved"])
    if lock.active_operation_id and lock.active_operation_id not in unresolved:
        try:
            current = lock_store.read()
            if current is not None and current.active_operation_id == lock.active_operation_id:
                lock_store.compare_and_swap(current.resource_version, active_operation_id=None)
        except Exception:
            unresolved.add(lock.active_operation_id)

    verification_pending = set(unresolved)
    if reconciliation["writes"] or lock.active_operation_id:
        verification_pending.update(initial_pending)
    try:
        live_objects = list(cluster.list_objects(lock_store.namespace))
    except Exception:
        return RecoveryResult(
            run_id=lock.run_id,
            closed=False,
            state="recovery-required",
            manual_recovery_required=True,
            pending_operation_ids=initial_pending,
            failed_checks=("inventory_observation",),
            evaluated_at=evaluated_at,
        )

    def close_lock() -> None:
        mark_operations_cleanup_verified(lock_store, Path(state_root), journal)
        transition_closed_and_delete(lock_store)

    verification = verify_cleanup(
        run_id=lock.run_id,
        lock_name=lock_store.name,
        baseline=baseline,
        live_objects=live_objects,
        journaled_objects=[reference_dict(reference) for reference in object_refs],
        pending_operation_ids=sorted(verification_pending),
        baseline_measurements=baseline_measurements,
        post_cleanup_measurements=post_cleanup_measurements,
        convergence=deployment_convergence(baseline, live_objects),
        delete_lock=close_lock,
        confirm_lock_absent=lambda: lock_store.read() is None,
    )
    residual = deduplicate_references(
        [*reconciliation["residual_objects"], *verification.residual_objects]
    )
    reported_pending = (
        ()
        if verification.passed
        else tuple(
            sorted(
                set(initial_pending) | set(str(item) for item in verification.pending_operation_ids)
            )
        )
    )
    return RecoveryResult(
        run_id=lock.run_id,
        closed=verification.passed,
        state=verification.state,
        manual_recovery_required=verification.manual_recovery_required,
        residual_objects=residual,
        pending_operation_ids=reported_pending,
        failed_checks=tuple(
            str(getattr(check, "value", check)) for check in verification.failed_checks
        ),
        evaluated_at=evaluated_at,
    )


def _failed_without_lock(state: str, evaluated_at: str, reason: str) -> RecoveryResult:
    return RecoveryResult(
        run_id="",
        closed=False,
        state=state,
        manual_recovery_required=True,
        failed_checks=(reason,),
        evaluated_at=evaluated_at,
    )
