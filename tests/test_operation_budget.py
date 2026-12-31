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
from uuid import UUID, uuid4

import pytest

from kimera.container.environment.operation_budget import JournalOperationBudget
from kimera.domain.journal import (
    JournalDocument,
    OperationClass,
    OperationRecord,
    OperationState,
)
from kimera.domain.object_ref import ObjectRef, ObjectScope

RUN_ID = UUID("00000000-0000-0000-0000-000000000010")


class FakeJournalStore:
    def __init__(self, document: JournalDocument) -> None:
        self.document = document

    def load_state(self) -> JournalDocument:
        return self.document


def operation(
    state: OperationState,
    result: str | None = None,
    operation_class: OperationClass = OperationClass.EXPERIMENT,
) -> OperationRecord:
    return OperationRecord(
        operation_id=uuid4(),
        run_id=RUN_ID,
        action="create_owned_object",
        exploit_type="mutate_rbac",
        target=ObjectRef(
            api_version="v1",
            kind="ServiceAccount",
            name="account",
            namespace="example",
            scope=ObjectScope.NAMESPACED,
        ),
        operation_class=operation_class,
        state=state,
        result=result,
        intent_at=datetime.now(tz=UTC),
    )


def budget_for(
    operations: tuple[OperationRecord, ...], maximum: int = 10
) -> JournalOperationBudget:
    return JournalOperationBudget(
        journal_store=FakeJournalStore(JournalDocument(operations=operations)),
        max_operations=maximum,
        run_id=RUN_ID,
    )


def test_unwritten_failed_operations_are_refunded_after_restart() -> None:
    operations = (
        operation(OperationState.FAILED, "aborted-before-write"),
        operation(OperationState.FAILED, "not-attempted"),
    )

    budget = budget_for(operations, maximum=2)

    assert budget.consumed == 0
    assert budget.remaining == 2
    assert budget.reserve(2) is True
    assert budget.remaining == 0
    budget.release(2)
    assert budget.remaining == 2


def test_write_evidence_consumes_the_complete_ambiguous_composite() -> None:
    operations = (
        operation(OperationState.FAILED, "not-attempted"),
        operation(OperationState.APPLIED, None),
    )

    budget = budget_for(operations, maximum=3)
    restarted = budget_for(operations, maximum=3)

    assert budget.consumed == 2
    assert budget.remaining == 1
    assert restarted.consumed == 2
    assert restarted.reserve(2) is False
    assert restarted.reserve(1) is True


def test_recovery_operations_do_not_consume_experiment_budget() -> None:
    operations = (
        operation(
            OperationState.APPLIED,
            operation_class=OperationClass.RECOVERY,
        ),
    )

    assert budget_for(operations).consumed == 0


def test_release_rejects_a_count_that_was_not_reserved() -> None:
    budget = budget_for(())

    with pytest.raises(ValueError, match="live reservation"):
        budget.release(1)
