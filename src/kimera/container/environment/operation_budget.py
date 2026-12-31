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

from typing import Any
from uuid import UUID

from kimera.domain.journal import OperationClass, OperationState

_NO_WRITE_RESULTS = frozenset({"aborted-before-write", "not-attempted"})


class JournalOperationBudget:
    """Cumulative experiment budget derived from journal evidence plus live reservations."""

    def __init__(self, *, journal_store: Any, max_operations: int, run_id: UUID) -> None:
        """Open the budget for one run without persisting a shadow copy."""
        if max_operations <= 0:
            raise ValueError("operation budget must be positive")
        self._journal_store = journal_store
        self._max_operations = max_operations
        self._run_id = run_id
        self._durable_consumed = self._count_durable_operations()
        self._reserved_in_memory = 0

    @property
    def consumed(self) -> int:
        """Units currently consumed by durable evidence or unreleased reservations."""
        return self._durable_consumed + self._reserved_in_memory

    @property
    def remaining(self) -> int:
        """Units available for a new composite experiment reservation."""
        return max(0, self._max_operations - self.consumed)

    def reserve(self, count: int) -> bool:
        """Reserve a complete composite count atomically, or deny without mutation."""
        if count <= 0:
            raise ValueError("budget reservation must be positive")
        if count > self.remaining:
            return False
        self._reserved_in_memory += count
        return True

    def release(self, count: int) -> None:
        """Release only a live reservation proven not to have attempted a write."""
        if count <= 0 or count > self._reserved_in_memory:
            raise ValueError("budget release does not match a live reservation")
        self._reserved_in_memory -= count

    def _count_durable_operations(self) -> int:
        document = self._journal_store.load_state()
        operations = [
            operation
            for operation in document.operations
            if operation.run_id == self._run_id
            and operation.operation_class is OperationClass.EXPERIMENT
        ]
        if not operations:
            return 0
        write_evidence = any(not _proven_unwritten(operation) for operation in operations)
        # v3 has no composite-group identifier; when write evidence exists, ambiguous
        # unwritten slots fail closed as part of an attempted composite reservation.
        return len(operations) if write_evidence else 0


def _proven_unwritten(operation: Any) -> bool:
    return operation.state is OperationState.FAILED and operation.result in _NO_WRITE_RESULTS
