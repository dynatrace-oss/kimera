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

import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, Mock, patch

import pytest

from kimera.container.core import journal
from kimera.container.core.journal import (
    begin_run,
    load_state,
    pending_operations,
    reconcile,
    record_applied,
    record_cleanup,
    record_failed,
    record_intent,
)
from kimera.container.core.k8s_client import K8sClient
from kimera.container.core.logger import SecurityLogger
from kimera.container.make_vulnerable.deployment_patch import DeploymentPatchExploit
from kimera.container.mutation.write_handlers import KubernetesWriteHandler
from kimera.domain.journal import OperationState
from kimera.domain.mutation import EffectAction, EffectSpec
from kimera.domain.object_ref import ObjectRef, ObjectScope


def _patch_state_path(tmp_path: Path) -> Any:
    return patch.object(journal, "_state_path", return_value=tmp_path / ".kimera-state.json")


def _write_v1(tmp_path: Path, operations: list[dict[str, str]]) -> None:
    (tmp_path / ".kimera-state.json").write_text(
        json.dumps({"operations": operations}), encoding="utf-8"
    )


def test_version_one_entry_migrates_idempotently(tmp_path: Path) -> None:
    _write_v1(
        tmp_path,
        [
            {
                "action": "make_vulnerable",
                "exploit_type": "t",
                "service": "svc",
                "namespace": "ns",
                "timestamp": "2026-01-01T00:00:00+00:00",
            }
        ],
    )
    with _patch_state_path(tmp_path):
        first = load_state()
        second = load_state()
    assert first == second
    assert len(first.operations) == 1
    assert first.operations[0].state is OperationState.APPLIED


def test_each_v1_operation_gets_own_run(tmp_path: Path) -> None:
    _write_v1(
        tmp_path,
        [
            {
                "action": "make_vulnerable",
                "exploit_type": "a",
                "service": "svc-a",
                "namespace": "ns",
                "timestamp": "2026-01-01T00:00:00+00:00",
            },
            {
                "action": "make_vulnerable",
                "exploit_type": "b",
                "service": "svc-b",
                "namespace": "ns",
                "timestamp": "2026-01-01T00:00:01+00:00",
            },
        ],
    )
    with _patch_state_path(tmp_path):
        doc = load_state()
    assert len(doc.runs) == 2
    assert len(doc.operations) == 2
    assert doc.operations[0].run_id != doc.operations[1].run_id


def test_corrupt_file_returns_empty_state(tmp_path: Path) -> None:
    (tmp_path / ".kimera-state.json").write_text("not valid json{{{", encoding="utf-8")
    with _patch_state_path(tmp_path):
        doc = load_state()
    assert doc.version == 3
    assert doc.operations == ()


def test_run_groups_its_operations(tmp_path: Path) -> None:
    with _patch_state_path(tmp_path):
        run_id = begin_run("ns")
        first = record_intent("make_vulnerable", "a", "svc-a", "ns", target_uid="u1")
        second = record_intent("make_vulnerable", "b", "svc-b", "ns", target_uid="u2")
        ops = pending_operations("ns")
    assert {op.run_id for op in ops} == {run_id}
    assert first != second


def test_intent_record_precedes_mutation(tmp_path: Path) -> None:
    with _patch_state_path(tmp_path):
        begin_run("ns")
        record_intent("make_vulnerable", "a", "svc-a", "ns", target_uid="u1")
        ops = pending_operations("ns")
    assert ops[0].state is OperationState.IN_PROGRESS


def test_mutation_success_records_applied(tmp_path: Path) -> None:
    with _patch_state_path(tmp_path):
        begin_run("ns")
        op = record_intent("make_vulnerable", "a", "svc-a", "ns", target_uid="u1")
        record_applied(op, "revision-2")
        doc = load_state()
    assert doc.operations[0].state is OperationState.APPLIED
    assert doc.operations[0].result == "revision-2"


def test_mutation_error_records_failed(tmp_path: Path) -> None:
    with _patch_state_path(tmp_path):
        begin_run("ns")
        op = record_intent("make_vulnerable", "a", "svc-a", "ns", target_uid="u1")
        record_failed(op, "patch rejected")
        doc = load_state()
    assert doc.operations[0].state is OperationState.FAILED


def test_cleanup_transition_preserves_entry(tmp_path: Path) -> None:
    with _patch_state_path(tmp_path):
        begin_run("ns")
        op = record_intent("make_vulnerable", "a", "svc-a", "ns", target_uid="u1")
        record_applied(op, "revision-2")
        record_cleanup(op)
        doc = load_state()
    assert len(doc.operations) == 1
    assert doc.operations[0].state is OperationState.CLEANUP_VERIFIED


def test_dangling_intent_adopts_without_replay(tmp_path: Path) -> None:
    observer = Mock(return_value=True)
    with _patch_state_path(tmp_path):
        begin_run("ns")
        record_intent("make_vulnerable", "a", "svc-a", "ns", target_uid="u1")
        reconcile(observer)
        doc = load_state()
    assert doc.operations[0].state is OperationState.APPLIED
    observer.assert_called_once()


def test_absent_change_marks_failed(tmp_path: Path) -> None:
    with _patch_state_path(tmp_path):
        begin_run("ns")
        record_intent("make_vulnerable", "a", "svc-a", "ns", target_uid="u1")
        reconcile(lambda op: False)
        doc = load_state()
    assert doc.operations[0].state is OperationState.FAILED


def test_journal_save_is_atomic(tmp_path: Path) -> None:
    with _patch_state_path(tmp_path):
        begin_run("ns")
        record_intent("make_vulnerable", "a", "svc-a", "ns", target_uid="u1")
    state_file = tmp_path / ".kimera-state.json"
    data = json.loads(state_file.read_text(encoding="utf-8"))
    assert data["version"] == 3
    assert list(tmp_path.glob("*.tmp")) == []


def test_uid_mismatch_blocks_cleanup_and_marks_manual_recovery(tmp_path: Path) -> None:
    k8s = MagicMock(spec=K8sClient)
    k8s.namespace = "test-ns"
    recreated = Mock()
    recreated.metadata.uid = "uid-2"
    recreated.metadata.resource_version = "7"
    k8s.get_deployment.return_value = recreated
    logger = MagicMock(spec=SecurityLogger)
    exploit = DeploymentPatchExploit(k8s, "test-svc", logger, config_key="privileged-containers")
    with _patch_state_path(tmp_path):
        operation_id = record_intent(
            "make_vulnerable", "privileged-containers", "test-svc", "test-ns", target_uid="uid-1"
        )
        record_applied(operation_id, "patched")
        result = exploit.revert()
        doc = load_state()
    assert result is False
    k8s.rollback_deployment.assert_not_called()
    logger.warning.assert_called_once()
    assert "recreated" in logger.warning.call_args.args[0]
    assert doc.runs[0].manual_recovery is True


def test_stale_resource_version_refuses_delete_without_write() -> None:
    transport = MagicMock(spec=K8sClient)
    transport.namespace = "test-ns"
    transport.networking_v1 = MagicMock()
    transport.networking_v1.read_namespaced_network_policy.return_value = {
        "metadata": {"uid": "uid-1", "resourceVersion": "2"}
    }
    handler = KubernetesWriteHandler(transport)
    target = ObjectRef(
        api_version="networking.k8s.io/v1",
        kind="NetworkPolicy",
        name="default-deny-all",
        namespace="test-ns",
        scope=ObjectScope.NAMESPACED,
        uid="uid-1",
        resource_version="1",
    )
    effect = EffectSpec(action=EffectAction.DELETE_OWNED_OBJECT, target=target)
    with pytest.raises(ValueError, match="resourceVersion"):
        handler.delete_owned_object(effect)
    transport.networking_v1.delete_namespaced_network_policy.assert_not_called()
