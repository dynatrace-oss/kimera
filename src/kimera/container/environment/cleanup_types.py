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

from enum import StrEnum

from pydantic import BaseModel, ConfigDict

from .baseline_capture import ObjectReference
from .baseline_compare import BaselineDifference


class CleanupCheck(StrEnum):
    """Verification checklist identifiers."""

    RUN_OWNED_ABSENCE = "run_owned_absence"
    BASELINE_UID_PRESERVATION = "baseline_uid_preservation"
    NEW_UNOWNED_BASELINE_OBJECTS = "new_unowned_baseline_objects"
    TYPED_DESIRED_STATE = "typed_desired_state"
    CONVERGENCE = "convergence"
    MEASUREMENT_EQUALITY = "measurement_equality"
    RESIDUAL_RUN_LABELS = "residual_run_labels"
    PENDING_OPERATIONS = "pending_operations"
    JOURNALED_OBJECT_REPLACEMENT = "journaled_object_replacement"
    LOCK_ABSENCE_CONFIRMATION = "lock_absence_confirmation"


class CleanupResult(BaseModel):
    """Structured cleanup verification result."""

    model_config = ConfigDict(frozen=True)

    passed: bool
    closed: bool
    state: str
    run_id: str
    manual_recovery_required: bool
    residual_objects: tuple[ObjectReference, ...] = ()
    pending_operation_ids: tuple[str, ...] = ()
    failed_checks: tuple[CleanupCheck, ...] = ()
    passed_checks: tuple[CleanupCheck, ...] = ()
    differences: tuple[BaselineDifference, ...] = ()

    @property
    def complete(self) -> bool:
        """Compatibility projection for orchestration callers."""
        return self.passed


def record_check(
    passed: set[CleanupCheck], failed: set[CleanupCheck], check: CleanupCheck, ok: bool
) -> None:
    """Record one checklist outcome."""
    if ok:
        passed.add(check)
    else:
        failed.add(check)


def ordered_checks(checks: set[CleanupCheck]) -> tuple[CleanupCheck, ...]:
    """Return checklist identifiers in deterministic order."""
    return tuple(sorted(checks, key=lambda check: check.value))
