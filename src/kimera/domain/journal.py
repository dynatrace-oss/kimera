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
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from .object_ref import ObjectRef


class OperationState(StrEnum):
    """Lifecycle state of one recorded side effect."""

    IN_PROGRESS = "in_progress"
    APPLIED = "applied"
    FAILED = "failed"
    CLEANUP_VERIFIED = "cleanup_verified"


class OperationClass(StrEnum):
    """Whether an operation is part of the experiment or its recovery."""

    EXPERIMENT = "experiment"
    RECOVERY = "recovery"


class ReceiptState(StrEnum):
    """The external receipt state projected from an operation state."""

    INTENT_RECORDED = "intent-recorded"
    APPLIED = "applied"
    FAILED = "failed"
    CLEANUP_VERIFIED = "cleanup-verified"


class RunPhase(StrEnum):
    """ValidationRun phases reachable from the journal projection."""

    COMPLETED = "Completed"
    OBSERVING = "Observing"
    EXECUTING = "Executing"
    MANUAL_RECOVERY_REQUIRED = "ManualRecoveryRequired"


_REDACTED = "<redacted>"
RECEIPT_MAX_BYTES = 1024

_SCALAR = Annotated[str, Field(max_length=255)]
_DIGEST = Annotated[str, Field(max_length=128)]
_REF = Annotated[str, Field(max_length=512)]


class _Record(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class RunRecord(_Record):
    """One mutating invocation."""

    run_id: UUID
    namespace: _SCALAR
    started_at: AwareDatetime
    manual_recovery: bool = False


class OperationRecord(_Record):
    """One recorded object side effect under a run."""

    operation_id: UUID
    run_id: UUID
    action: _SCALAR
    exploit_type: _SCALAR
    target: ObjectRef
    operation_class: OperationClass = OperationClass.EXPERIMENT
    cleanup_of: UUID | None = None
    state: OperationState
    digest: _DIGEST | None = None
    result: _SCALAR | None = None
    bundle_ref: _REF | None = None
    intent_at: AwareDatetime | None = None
    applied_at: AwareDatetime | None = None
    failed_at: AwareDatetime | None = None
    verified_at: AwareDatetime | None = None

    @property
    def service(self) -> str:
        """Return the legacy service anchor when it is a verified object name."""
        return self.target.name or ""

    @property
    def namespace(self) -> str:
        """Return the target namespace for namespaced legacy consumers."""
        return self.target.namespace or ""

    @property
    def target_uid(self) -> str | None:
        """Return the target UID for legacy consumers."""
        return self.target.uid

    @property
    def resource_version(self) -> str | None:
        """Return the target resourceVersion for legacy consumers."""
        return self.target.resource_version


class JournalDocument(_Record):
    """The on-disk journal. Versions 1 and 2 are migration inputs only."""

    version: Literal[3] = 3
    runs: tuple[RunRecord, ...] = ()
    operations: tuple[OperationRecord, ...] = ()


class Receipt(_Record):
    """Bounded operation receipt. No payload fields or object specifications."""

    operation_id: UUID
    run_id: UUID
    state: ReceiptState
    target_uid: _SCALAR | None = None
    digest: _DIGEST | None = None
    result: _SCALAR | None = None
    bundle_ref: _REF | None = None


class RunStatus(_Record):
    """Projected ValidationRun status for one run."""

    run_id: UUID
    phase: RunPhase
    outcome: str | None = None


class MigrationResult(_Record):
    """The journal-to-CR migration output."""

    runs: tuple[RunStatus, ...] = ()
    receipts: tuple[Receipt, ...] = ()


def redact_secret(value: str) -> str:
    """Replace a secret with a constant marker, never a derived hash."""
    return _REDACTED


def receipt_state(state: OperationState) -> ReceiptState:
    """Map one operation state to its receipt state."""
    return {
        OperationState.IN_PROGRESS: ReceiptState.INTENT_RECORDED,
        OperationState.APPLIED: ReceiptState.APPLIED,
        OperationState.FAILED: ReceiptState.FAILED,
        OperationState.CLEANUP_VERIFIED: ReceiptState.CLEANUP_VERIFIED,
    }[state]


def project_phase(
    operations: tuple[OperationRecord, ...], *, manual_recovery: bool = False
) -> RunPhase:
    """Project one run's operations onto a ValidationRun phase."""
    if manual_recovery:
        return RunPhase.MANUAL_RECOVERY_REQUIRED
    states = {op.state for op in operations}
    if OperationState.IN_PROGRESS in states:
        return RunPhase.EXECUTING
    if OperationState.APPLIED in states:
        return RunPhase.OBSERVING
    return RunPhase.COMPLETED


def _outcome(operations: tuple[OperationRecord, ...]) -> str | None:
    states = {op.state for op in operations}
    if not states:
        return None
    if states == {OperationState.CLEANUP_VERIFIED}:
        return "succeeded"
    if (
        OperationState.FAILED in states
        and OperationState.IN_PROGRESS not in states
        and OperationState.APPLIED not in states
    ):
        return "failed"
    return None


def _receipt_size(receipt: Receipt) -> int:
    return len(receipt.model_dump_json().encode("utf-8"))


def _bounded_receipt(receipt: Receipt) -> Receipt:
    bounded = receipt
    for field in ("result", "bundle_ref", "digest", "target_uid"):
        if _receipt_size(bounded) <= RECEIPT_MAX_BYTES:
            return bounded
        bounded = bounded.model_copy(update={field: None})
    return bounded


def _receipt(operation: OperationRecord) -> Receipt:
    return _bounded_receipt(
        Receipt(
            operation_id=operation.operation_id,
            run_id=operation.run_id,
            state=receipt_state(operation.state),
            target_uid=operation.target.uid,
            digest=operation.digest,
            result=operation.result,
            bundle_ref=operation.bundle_ref,
        )
    )


def migrate(journal: JournalDocument) -> MigrationResult:
    """Map a journal document onto run statuses and bounded operation receipts."""
    by_run: dict[UUID, tuple[OperationRecord, ...]] = {}
    for operation in journal.operations:
        by_run.setdefault(operation.run_id, ())
        by_run[operation.run_id] = (*by_run[operation.run_id], operation)

    runs = tuple(
        RunStatus(
            run_id=run.run_id,
            phase=project_phase(by_run.get(run.run_id, ()), manual_recovery=run.manual_recovery),
            outcome=_outcome(by_run.get(run.run_id, ())),
        )
        for run in journal.runs
    )
    receipts = tuple(_receipt(operation) for operation in journal.operations)
    return MigrationResult(runs=runs, receipts=receipts)
