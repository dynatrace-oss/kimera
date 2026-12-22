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

import hashlib
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import pytest

from kimera.domain.journal import (
    JournalDocument,
    OperationRecord,
    OperationState,
    ReceiptState,
    RunPhase,
    RunRecord,
    migrate,
    project_phase,
    receipt_state,
    redact_secret,
)
from kimera.domain.object_ref import ObjectRef, ObjectScope


def _target() -> ObjectRef:
    return ObjectRef(
        api_version="apps/v1",
        kind="Deployment",
        name="svc",
        namespace="ns",
        scope=ObjectScope.NAMESPACED,
        uid=None,
        resource_version=None,
    )


def _op(state: OperationState, run_id: UUID | None = None, **extra: Any) -> OperationRecord:
    return OperationRecord(
        operation_id=uuid4(),
        run_id=run_id or uuid4(),
        action="make_vulnerable",
        exploit_type="privileged-containers",
        target=_target(),
        state=state,
        **extra,
    )


def _run(states: tuple[OperationState, ...]) -> tuple[RunRecord, tuple[OperationRecord, ...]]:
    run_id = uuid4()
    ops = tuple(_op(state, run_id=run_id) for state in states)
    return RunRecord(run_id=run_id, namespace="ns", started_at=datetime.now(tz=UTC)), ops


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        (OperationState.IN_PROGRESS, ReceiptState.INTENT_RECORDED),
        (OperationState.APPLIED, ReceiptState.APPLIED),
        (OperationState.FAILED, ReceiptState.FAILED),
        (OperationState.CLEANUP_VERIFIED, ReceiptState.CLEANUP_VERIFIED),
    ],
)
def test_every_state_maps_to_receipt(state: OperationState, expected: ReceiptState) -> None:
    assert receipt_state(state) is expected


@pytest.mark.parametrize(
    ("states", "expected"),
    [
        ((OperationState.CLEANUP_VERIFIED,), RunPhase.COMPLETED),
        ((OperationState.IN_PROGRESS,), RunPhase.EXECUTING),
        ((OperationState.APPLIED,), RunPhase.OBSERVING),
        ((OperationState.FAILED, OperationState.CLEANUP_VERIFIED), RunPhase.COMPLETED),
    ],
)
def test_run_projection_maps_to_phase(
    states: tuple[OperationState, ...], expected: RunPhase
) -> None:
    _, ops = _run(states)
    assert project_phase(ops) is expected


def test_migration_is_idempotent() -> None:
    run, ops = _run((OperationState.APPLIED,))
    doc = JournalDocument(runs=(run,), operations=ops)
    assert migrate(doc) == migrate(doc)


def test_cleanup_evidence_reference_survives() -> None:
    run, ops = _run((OperationState.CLEANUP_VERIFIED,))
    op = ops[0].model_copy(update={"bundle_ref": "s3://bucket/key"})
    result = migrate(JournalDocument(runs=(run,), operations=(op,)))
    assert result.receipts[0].bundle_ref == "s3://bucket/key"


def test_receipt_stays_within_size_limit() -> None:
    run, ops = _run((OperationState.APPLIED,))
    target = ops[0].target.model_copy(update={"uid": "u" * 40})
    op = ops[0].model_copy(update={"target": target, "digest": "a" * 64, "result": "r" * 255})
    receipt = migrate(JournalDocument(runs=(run,), operations=(op,))).receipts[0]
    assert len(receipt.model_dump_json()) <= 1024
    assert "payload" not in receipt.model_dump()
    assert "target" not in receipt.model_dump()


def test_secret_value_is_dropped_not_hashed() -> None:
    assert redact_secret("token-abc") == redact_secret("token-xyz")
    assert redact_secret("token-abc") == "<redacted>"
    assert redact_secret("token-abc") != hashlib.sha256(b"token-abc").hexdigest()
