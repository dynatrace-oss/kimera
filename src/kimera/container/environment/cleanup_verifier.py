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
from typing import Any

from .baseline_capture import Baseline, ObjectReference
from .baseline_compare import compare_baseline
from .cleanup_orchestrator import CleanupVerifier
from .cleanup_scan import (
    baseline_identity_failures,
    converged,
    journaled_replacements,
    new_unowned_baseline_objects,
    run_owned_objects,
)
from .cleanup_types import CleanupCheck, CleanupResult, ordered_checks, record_check
from .measurements import (
    compare_measurement_sets,
    determined_measurement_evidence,
    evaluate_post_cleanup_outcomes,
)
from .object_state import deduplicate_references, reference_from_live

__all__ = ["CleanupCheck", "CleanupResult", "CleanupVerifier", "verify_cleanup"]


def verify_cleanup(
    *,
    run_id: str,
    lock_name: str,
    baseline: Baseline,
    live_objects: list[dict[str, Any]],
    journaled_objects: list[dict[str, Any]],
    pending_operation_ids: list[str],
    baseline_measurements: dict[str, dict[str, Any]],
    post_cleanup_measurements: dict[str, dict[str, Any]],
    convergence: dict[str, dict[str, Any]],
    delete_lock: Callable[[], None],
    confirm_lock_absent: Callable[[], bool],
) -> CleanupResult:
    """Evaluate the complete checklist and delete the lock only after every prior check passes."""
    passed_checks: set[CleanupCheck] = set()
    failed_checks: set[CleanupCheck] = set()
    residuals: list[ObjectReference] = []

    run_owned = run_owned_objects(live_objects, run_id=run_id, lock_name=lock_name)
    record_check(passed_checks, failed_checks, CleanupCheck.RUN_OWNED_ABSENCE, not run_owned)
    record_check(passed_checks, failed_checks, CleanupCheck.RESIDUAL_RUN_LABELS, not run_owned)
    residuals.extend(reference_from_live(kubernetes_object) for kubernetes_object in run_owned)

    uid_failures = baseline_identity_failures(baseline, live_objects)
    record_check(
        passed_checks,
        failed_checks,
        CleanupCheck.BASELINE_UID_PRESERVATION,
        not uid_failures,
    )
    residuals.extend(uid_failures)

    external_objects = new_unowned_baseline_objects(
        baseline,
        live_objects,
        run_id=run_id,
        lock_name=lock_name,
    )
    record_check(
        passed_checks,
        failed_checks,
        CleanupCheck.NEW_UNOWNED_BASELINE_OBJECTS,
        not external_objects,
    )
    residuals.extend(external_objects)

    comparison = compare_baseline(baseline, live_objects)
    desired_differences = tuple(
        difference
        for difference in comparison.differences
        if difference.field_path != "/metadata/uid"
    )
    record_check(
        passed_checks,
        failed_checks,
        CleanupCheck.TYPED_DESIRED_STATE,
        not desired_differences,
    )

    is_converged = all(converged(status) for status in convergence.values())
    record_check(passed_checks, failed_checks, CleanupCheck.CONVERGENCE, is_converged)

    valid_baseline_measurements = determined_measurement_evidence(baseline_measurements)
    valid_post_measurements = determined_measurement_evidence(post_cleanup_measurements)
    measurement_comparison = compare_measurement_sets(
        valid_baseline_measurements or {}, valid_post_measurements or {}
    )
    measurement_decision = evaluate_post_cleanup_outcomes(valid_post_measurements or {})
    record_check(
        passed_checks,
        failed_checks,
        CleanupCheck.MEASUREMENT_EQUALITY,
        valid_baseline_measurements is not None
        and valid_post_measurements is not None
        and measurement_comparison.matches
        and measurement_decision.complete,
    )

    record_check(
        passed_checks,
        failed_checks,
        CleanupCheck.PENDING_OPERATIONS,
        not pending_operation_ids,
    )

    replacements = journaled_replacements(journaled_objects, live_objects, run_id=run_id)
    record_check(
        passed_checks,
        failed_checks,
        CleanupCheck.JOURNALED_OBJECT_REPLACEMENT,
        not replacements,
    )
    residuals.extend(replacements)

    if not failed_checks:
        try:
            delete_lock()
            lock_is_absent = confirm_lock_absent()
        except Exception:
            lock_is_absent = False
        record_check(
            passed_checks,
            failed_checks,
            CleanupCheck.LOCK_ABSENCE_CONFIRMATION,
            lock_is_absent,
        )

    passed = not failed_checks
    manual_recovery = bool(
        failed_checks.intersection(
            {
                CleanupCheck.BASELINE_UID_PRESERVATION,
                CleanupCheck.NEW_UNOWNED_BASELINE_OBJECTS,
                CleanupCheck.TYPED_DESIRED_STATE,
                CleanupCheck.JOURNALED_OBJECT_REPLACEMENT,
            }
        )
    )
    return CleanupResult(
        passed=passed,
        closed=passed,
        state="closed" if passed else "recovery-required",
        run_id=run_id,
        manual_recovery_required=manual_recovery,
        residual_objects=deduplicate_references(residuals),
        pending_operation_ids=tuple(str(operation_id) for operation_id in pending_operation_ids),
        failed_checks=ordered_checks(failed_checks),
        passed_checks=ordered_checks(passed_checks),
        differences=comparison.differences,
    )
