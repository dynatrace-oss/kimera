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
import os

import pytest

from kimera.container.environment.baseline_capture import extract_desired_state
from kimera.container.mutation.guarded_writer import GuardedMutationWriter
from kimera.container.mutation.write_handlers import KubernetesWriteHandler
from kimera.domain.mutation import EffectAction, EffectSpec
from kimera.domain.object_ref import ObjectRef, ObjectScope

from .harness_assertions import command_output, journal_operations, read_lock_data, recovery_json
from .harness_environment import HarnessEnvironment

pytestmark = pytest.mark.skipif(
    os.environ.get("KIMERA_KIND_HARNESS") != "1",
    reason="opt-in kind harness requires KIMERA_KIND_HARNESS=1",
)


def test_first_mutation_opens_run(
    kind_harness: HarnessEnvironment, harness_state: dict[str, str]
) -> None:
    result = kind_harness.run_kimera(
        [
            "exploit",
            "missing-resource-limits",
            "--mode",
            "vulnerable",
            "--service",
            kind_harness.target_name,
        ],
        include_approval=True,
    )
    assert result.returncode == 0, command_output(result)

    lock = kind_harness.lock_object()
    assert lock is not None
    lock_data = read_lock_data(lock)
    assert lock_data["phase"] == "open"
    assert lock_data["active_operation_id"] == ""
    assert lock_data["profile_digest"] == kind_harness.profile_digest
    expected_artifact_digest = hashlib.sha256(
        kind_harness.approval_artifact.encode("ascii")
    ).hexdigest()
    assert lock_data["approval_digest"] == expected_artifact_digest
    assert (kind_harness.environment_state_path / "approvals.json").is_file()

    deployment = kind_harness.target_deployment()
    container = deployment["spec"]["template"]["spec"]["containers"][0]
    resources = container.get("resources") or {}
    assert not resources.get("limits")
    assert not resources.get("requests")

    operations = journal_operations(kind_harness)
    assert len(operations) == 1
    assert operations[0]["run_id"] == lock_data["run_id"]
    assert operations[0]["state"] == "applied"
    assert operations[0]["action"] == "patch_deployment"

    baseline = kind_harness.baseline()
    measurements = baseline.get("measurements", {})
    assert set(measurements) == {
        "application-health",
        "cloud-metadata-control",
        "kubernetes-api-control",
        "cross-namespace-control",
    }
    outcomes = {name: evidence.get("outcome") for name, evidence in measurements.items()}
    assert outcomes == {
        "application-health": "status_2xx",
        "cloud-metadata-control": "closed",
        "kubernetes-api-control": "open",
        "cross-namespace-control": "closed",
    }
    harness_state["run_id"] = lock_data["run_id"]


def test_compatible_mutation_joins_open_run_without_artifact(
    kind_harness: HarnessEnvironment, harness_state: dict[str, str]
) -> None:
    result = kind_harness.run_kimera(
        [
            "exploit",
            "dangerous-capabilities",
            "--mode",
            "vulnerable",
            "--service",
            kind_harness.target_name,
        ]
    )
    assert result.returncode == 0, command_output(result)

    lock = kind_harness.lock_object()
    assert lock is not None
    lock_data = read_lock_data(lock)
    assert lock_data["run_id"] == harness_state["run_id"]
    assert lock_data["phase"] == "open"
    assert lock_data["active_operation_id"] == ""

    journal = kind_harness.journal()
    assert len(journal.get("runs", [])) == 1
    operations = journal_operations(kind_harness)
    assert len(operations) == 2
    assert {operation["run_id"] for operation in operations} == {harness_state["run_id"]}
    assert [operation["state"] for operation in operations] == ["applied", "applied"]

    pod_spec = kind_harness.target_deployment()["spec"]["template"]["spec"]
    container = pod_spec["containers"][0]
    assert pod_spec.get("hostPID") is True
    assert container["securityContext"].get("privileged") is True
    assert "NET_ADMIN" in container["securityContext"]["capabilities"]["add"]


def test_crash_reconciliation_blocks_new_mutation(
    kind_harness: HarnessEnvironment, harness_state: dict[str, str]
) -> None:
    session = kind_harness.open_session_in_process()
    assert str(session.run_id) == harness_state["run_id"]
    assert session.runtime.admission_outcome == "joined"

    run_id = harness_state["run_id"]
    policy_name = f"kind-harness-crash-{run_id[:8]}"
    manifest = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": policy_name,
            "namespace": kind_harness.namespace,
            "labels": {
                "app.kubernetes.io/managed-by": "kimera",
                "kimera.io/run-id": run_id,
            },
        },
        "spec": {
            "podSelector": {"matchLabels": {"app": "kind-harness-unmatched"}},
            "policyTypes": ["Ingress"],
            "ingress": [],
        },
    }
    target = ObjectRef(
        api_version="networking.k8s.io/v1",
        kind="NetworkPolicy",
        name=policy_name,
        namespace=kind_harness.namespace,
        scope=ObjectScope.NAMESPACED,
    )
    effect = EffectSpec(
        action=EffectAction.CREATE_OWNED_OBJECT,
        target=target,
        body=manifest,
    )
    writer = GuardedMutationWriter.for_session(session)
    operation = writer.begin_operation("mutate_network_policy", [effect])
    write_handler = KubernetesWriteHandler(session.runtime.kubernetes_client)
    write_handler.create_owned_object(effect)
    harness_state["crash_operation_id"] = str(operation.operation_id_for(effect))
    harness_state["crash_policy_name"] = policy_name

    created = kind_harness.kubectl_object_or_none(
        ["get", "networkpolicy", policy_name, "-n", kind_harness.namespace]
    )
    assert created is not None
    lock = kind_harness.lock_object()
    assert lock is not None
    lock_data = read_lock_data(lock)
    assert lock_data["active_operation_id"]
    crash_operations = [
        item
        for item in journal_operations(kind_harness)
        if item["operation_id"] == harness_state["crash_operation_id"]
    ]
    assert len(crash_operations) == 1
    assert crash_operations[0]["state"] == "in_progress"
    assert crash_operations[0]["target"]["uid"] is None

    denied = kind_harness.run_kimera(
        [
            "exploit",
            "host-namespace-sharing",
            "--mode",
            "vulnerable",
            "--service",
            kind_harness.target_name,
        ]
    )
    assert denied.returncode == 1, command_output(denied)
    assert kind_harness.lock_object() is not None
    assert (
        read_lock_data(kind_harness.lock_object() or {})["active_operation_id"]
        == lock_data["active_operation_id"]
    )


def test_recovery_through_production_revert(
    kind_harness: HarnessEnvironment, harness_state: dict[str, str]
) -> None:
    kind_harness.approval_path.unlink(missing_ok=True)
    first = kind_harness.run_revert()
    assert first.returncode == 1, command_output(first)
    first_result = recovery_json(first)
    assert first_result["run_id"] == harness_state["run_id"]
    assert first_result["closed"] is False
    assert first_result["state"] == "recovery-required"
    assert "pending_operations" in first_result["failed_checks"]
    assert harness_state["crash_operation_id"] in first_result["pending_operation_ids"]

    assert (
        kind_harness.kubectl_object_or_none(
            [
                "get",
                "networkpolicy",
                harness_state["crash_policy_name"],
                "-n",
                kind_harness.namespace,
            ]
        )
        is None
    )
    lock = kind_harness.lock_object()
    assert lock is not None
    lock_data = read_lock_data(lock)
    assert lock_data["phase"] == "recovery-required"
    assert lock_data["active_operation_id"] == ""

    kind_harness.wait_target_converged()
    second = kind_harness.run_revert()
    assert second.returncode == 0, command_output(second)
    second_result = recovery_json(second)
    assert second_result["closed"] is True
    assert second_result["state"] == "closed"
    assert second_result["failed_checks"] == []


def test_cleanup_verification_evidence(
    kind_harness: HarnessEnvironment, harness_state: dict[str, str]
) -> None:
    assert kind_harness.lock_object() is None
    assert (
        kind_harness.kubectl_object_or_none(
            [
                "get",
                "networkpolicy",
                harness_state["crash_policy_name"],
                "-n",
                kind_harness.namespace,
            ]
        )
        is None
    )

    run_id = harness_state["run_id"]
    labeled_pods = kind_harness.kubectl_json(
        [
            "get",
            "pods",
            "-n",
            kind_harness.namespace,
            "-l",
            f"kimera.io/run-id={run_id}",
        ]
    )
    assert labeled_pods.get("items") == []
    labeled_policies = kind_harness.kubectl_json(
        [
            "get",
            "networkpolicies",
            "-n",
            kind_harness.namespace,
            "-l",
            f"kimera.io/run-id={run_id}",
        ]
    )
    assert labeled_policies.get("items") == []

    baseline = kind_harness.baseline()
    snapshots = baseline.get("objects", [])
    target_snapshots = [
        snapshot
        for snapshot in snapshots
        if snapshot.get("object_ref", {}).get("kind") == "Deployment"
        and snapshot.get("object_ref", {}).get("name") == kind_harness.target_name
    ]
    assert len(target_snapshots) == 1
    live = kind_harness.target_deployment()
    assert extract_desired_state(live) == target_snapshots[0]["desired_state"]

    operations = journal_operations(kind_harness)
    assert len(operations) >= 3
    assert {operation["state"] for operation in operations} == {"cleanup_verified"}
    assert {operation["run_id"] for operation in operations} == {run_id}


def test_consumed_nonce_cannot_open_after_closure(kind_harness: HarnessEnvironment) -> None:
    kind_harness.approval_path.write_text(kind_harness.approval_artifact, encoding="ascii")
    denied = kind_harness.run_kimera(
        [
            "exploit",
            "missing-resource-limits",
            "--mode",
            "vulnerable",
            "--service",
            kind_harness.target_name,
        ],
        include_approval=True,
    )

    assert denied.returncode != 0, command_output(denied)
    assert "nonce" in (denied.stdout + denied.stderr).lower()
    assert kind_harness.lock_object() is None
