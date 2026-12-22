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
from datetime import datetime, timedelta
from typing import Any

from .cleanup_scan import lock_absent
from .cleanup_types import CleanupCheck, CleanupResult, ordered_checks, record_check


class CleanupVerifier:
    """Orchestrate controller convergence and final lock closure through explicit ports."""

    def __init__(
        self,
        *,
        transport: Any,
        lock: Any,
        journal: Any,
        clock: Callable[[], datetime],
        convergence_deadline_seconds: int,
    ) -> None:
        """Configure the explicit convergence, lock, journal, and clock ports."""
        self.transport = transport
        self.lock = lock
        self.journal = journal
        self.clock = clock
        self.convergence_deadline_seconds = convergence_deadline_seconds

    def verify(self, *, object_refs: list[Any]) -> CleanupResult:
        """Wait for typed object convergence, then close only when absence is confirmed."""
        is_converged = True
        deadline = timedelta(seconds=self.convergence_deadline_seconds)
        for object_ref in object_refs:
            started = self.clock()
            try:
                observed = bool(
                    self.transport.wait_for_convergence(
                        object_ref, self.convergence_deadline_seconds
                    )
                )
            except Exception:
                observed = False
            if not observed or self.clock() - started > deadline:
                is_converged = False
                break

        pending_operation_ids, pending_clear = self._pending_operations()
        failed: set[CleanupCheck] = set()
        passed: set[CleanupCheck] = set()
        record_check(passed, failed, CleanupCheck.CONVERGENCE, is_converged)
        record_check(passed, failed, CleanupCheck.PENDING_OPERATIONS, pending_clear)
        if is_converged and pending_clear:
            if hasattr(self.lock, "transition"):
                self.lock.transition("closed")
            elif hasattr(self.lock, "phase"):
                self.lock.phase = "closed"
            self.lock.delete()
            record_check(
                passed,
                failed,
                CleanupCheck.LOCK_ABSENCE_CONFIRMATION,
                lock_absent(self.lock),
            )
        complete = not failed
        return CleanupResult(
            passed=complete,
            closed=complete,
            state="closed" if complete else "recovery-required",
            run_id=str(getattr(self.lock, "run_id", "")),
            manual_recovery_required=False,
            pending_operation_ids=pending_operation_ids,
            failed_checks=ordered_checks(failed),
            passed_checks=ordered_checks(passed),
        )

    def _pending_operations(self) -> tuple[tuple[str, ...], bool]:
        pending_operations = getattr(self.journal, "pending_operations", None)
        if not callable(pending_operations):
            return (), True
        try:
            operations = list(pending_operations())
        except Exception:
            return (), False
        operation_ids = tuple(
            str(operation_id)
            for operation in operations
            for operation_id in (
                operation.get("operation_id")
                if isinstance(operation, dict)
                else getattr(operation, "operation_id", None),
            )
            if operation_id
        )
        return operation_ids, not operation_ids
