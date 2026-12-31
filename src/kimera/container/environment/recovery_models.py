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
from typing import Any

from pydantic import BaseModel, ConfigDict

from .baseline_capture import ObjectReference


class ObservationOutcome(StrEnum):
    """Observation result for an uncertain write."""

    OBSERVED = "observed"
    ABSENT = "absent"
    UNKNOWN = "unknown"


class ObservationReconciliation(BaseModel):
    """Result of resolving uncertain journal operations by observation."""

    model_config = ConfigDict(frozen=True)

    cleanup_complete: bool
    undetermined_operations: tuple[Any, ...] = ()


class RecoveryResult(BaseModel):
    """Structured recovery status emitted to operators and orchestration callers."""

    model_config = ConfigDict(frozen=True)

    run_id: str
    closed: bool
    state: str
    manual_recovery_required: bool
    residual_objects: tuple[ObjectReference, ...] = ()
    pending_operation_ids: tuple[str, ...] = ()
    failed_checks: tuple[str, ...] = ()
    local_state_consistent: bool = True
    evaluated_at: str

    @property
    def complete(self) -> bool:
        """Compatibility projection for completion-oriented callers."""
        return self.closed
