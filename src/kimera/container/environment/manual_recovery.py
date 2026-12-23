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

from datetime import datetime
from pathlib import Path
from typing import Any

from .object_state import has_run_labels, is_lock_object, reference_from_live
from .recovery_models import RecoveryResult
from .run_documents import transition_closed_and_delete
from .state_store import StateIntegrityError, check_run_consistency
from .utc_format import format_utc_instant


def complete_manual_recovery(
    *,
    lock_store: Any,
    state_root: Path,
    cluster: Any,
    now: datetime,
    acknowledge: bool,
) -> RecoveryResult:
    """Close a manually repaired run only after explicit operator acknowledgement."""
    evaluated_at = format_utc_instant(now)
    try:
        lock = lock_store.read()
    except Exception as e:
        return RecoveryResult(
            run_id="",
            closed=False,
            state="lock-read-failed",
            manual_recovery_required=True,
            failed_checks=(str(e),),
            evaluated_at=evaluated_at,
        )
    run_id = lock.run_id if lock is not None else ""
    if not acknowledge:
        return RecoveryResult(
            run_id=run_id,
            closed=False,
            state="recovery-required",
            manual_recovery_required=True,
            failed_checks=("manual_acknowledgement",),
            evaluated_at=evaluated_at,
        )
    if lock is None:
        return RecoveryResult(
            run_id="",
            closed=False,
            state="recovery-required",
            manual_recovery_required=True,
            failed_checks=("lock_absent",),
            evaluated_at=evaluated_at,
        )

    try:
        local_state_consistent = check_run_consistency(
            Path(state_root),
            cluster_uid=lock_store.cluster_uid,
            namespace_uid=lock_store.namespace_uid,
            run_id=lock.run_id,
            profile_digest=lock.profile_digest,
            evaluate_approval_state=False,
        ).consistent
    except (OSError, ValueError, StateIntegrityError):
        local_state_consistent = False
    try:
        live_objects = list(cluster.list_objects(lock_store.namespace))
    except Exception:
        return RecoveryResult(
            run_id=run_id,
            closed=False,
            state="recovery-required",
            manual_recovery_required=True,
            failed_checks=("inventory_observation",),
            local_state_consistent=local_state_consistent,
            evaluated_at=evaluated_at,
        )
    residual = tuple(
        reference_from_live(kubernetes_object)
        for kubernetes_object in live_objects
        if has_run_labels(kubernetes_object, lock.run_id)
        and not is_lock_object(kubernetes_object, lock_store.name)
    )
    if residual:
        return RecoveryResult(
            run_id=run_id,
            closed=False,
            state="recovery-required",
            manual_recovery_required=True,
            residual_objects=residual,
            failed_checks=("run_owned_absence",),
            local_state_consistent=local_state_consistent,
            evaluated_at=evaluated_at,
        )

    try:
        transition_closed_and_delete(lock_store)
        closed = lock_store.read() is None
    except Exception:
        closed = False
    return RecoveryResult(
        run_id=run_id,
        closed=closed,
        state="closed" if closed else "recovery-required",
        manual_recovery_required=not closed,
        failed_checks=() if closed else ("lock_absence_confirmation",),
        local_state_consistent=local_state_consistent,
        evaluated_at=evaluated_at,
    )
