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
from typing import Any

from tests.environment_guard.support import NAMESPACE, RUN_ID, load_contract_module
from tests.environment_guard.test_baseline_capture import (
    as_plain,
    capture_baseline,
    find_object,
    flatten_inventory,
    load_inventory,
)
from tests.environment_guard.test_measurements import measurement_outcomes

LOCK_NAME = "kimera-run-lock-0000000000000001"
PENDING_OPERATION_ID = "00000000-0000-0000-0000-000000000020"
RUN_CREATED_PROBE_UID = "00000000-0000-0000-0000-000000000901"
REPLACEMENT_PROBE_UID = "00000000-0000-0000-0000-000000000902"
EXPECTED_CHECKS = {
    "run_owned_absence",
    "baseline_uid_preservation",
    "new_unowned_baseline_objects",
    "typed_desired_state",
    "convergence",
    "measurement_equality",
    "residual_run_labels",
    "pending_operations",
    "journaled_object_replacement",
    "lock_absence_confirmation",
}


class FakeLock:
    def __init__(self, *, confirmation: bool = True) -> None:
        self.present = True
        self.confirmation = confirmation
        self.events: list[str] = []

    def delete(self) -> None:
        self.events.append("delete")
        self.present = False

    def confirm_absent(self) -> bool:
        self.events.append("confirm")
        return self.confirmation and not self.present


def lock_object() -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": LOCK_NAME,
            "namespace": NAMESPACE,
            "uid": "00000000-0000-0000-0000-000000000999",
            "labels": {
                "app.kubernetes.io/managed-by": "kimera",
                "kimera.io/run-id": RUN_ID,
            },
        },
        "data": {"run_id": RUN_ID, "phase": "cleaning"},
    }


def converged_deployment(observed_generation: int = 6) -> dict[str, dict[str, Any]]:
    return {
        "example-web": {
            "timed_out": False,
            "observed_generation": observed_generation,
            "post_write_generation": observed_generation,
            "updated_replicas": 1,
            "ready_replicas": 1,
            "available_replicas": 1,
            "required_replicas": 1,
        },
    }


def verification_fixture() -> tuple[Any, list[dict[str, Any]]]:
    inventory = load_inventory()
    baseline = capture_baseline(inventory)
    live_objects = flatten_inventory(inventory)
    live_objects.append(lock_object())
    return baseline, live_objects


def execute_verification(
    baseline: Any,
    live_objects: list[dict[str, Any]],
    lock: FakeLock,
    *,
    journaled_objects: list[dict[str, Any]] | None = None,
    pending_operation_ids: list[str] | None = None,
    post_cleanup_measurements: dict[str, dict[str, Any]] | None = None,
    convergence: dict[str, dict[str, Any]] | None = None,
) -> Any:
    module = load_contract_module("kimera.container.environment.cleanup_verifier")
    return module.verify_cleanup(
        run_id=RUN_ID,
        lock_name=LOCK_NAME,
        baseline=baseline,
        live_objects=live_objects,
        journaled_objects=journaled_objects if journaled_objects is not None else [],
        pending_operation_ids=pending_operation_ids if pending_operation_ids is not None else [],
        baseline_measurements=measurement_outcomes(application_status=200),
        post_cleanup_measurements=(
            post_cleanup_measurements
            if post_cleanup_measurements is not None
            else measurement_outcomes(application_status=204)
        ),
        convergence=convergence if convergence is not None else converged_deployment(),
        delete_lock=lock.delete,
        confirm_lock_absent=lock.confirm_absent,
    )


def check_names(checks: Any) -> set[str]:
    return {str(getattr(check, "value", check)) for check in checks}


def object_ref_matches(reference: dict[str, Any], kind: str, name: str) -> bool:
    return reference.get("kind") == kind and reference.get("name") == name


def run_owned_network_policy() -> dict[str, Any]:
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": "example-run-policy",
            "namespace": NAMESPACE,
            "uid": "00000000-0000-0000-0000-000000000801",
            "labels": {
                "app.kubernetes.io/managed-by": "kimera",
                "kimera.io/run-id": RUN_ID,
            },
        },
        "spec": {"podSelector": {}, "policyTypes": ["Egress"]},
    }


def external_network_policy() -> dict[str, Any]:
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": "example-external-policy",
            "namespace": NAMESPACE,
            "uid": "00000000-0000-0000-0000-000000000202",
        },
        "spec": {"podSelector": {}, "policyTypes": ["Ingress"]},
    }


def journaled_probe_reference() -> dict[str, Any]:
    return {
        "api_version": "v1",
        "kind": "Pod",
        "namespace": NAMESPACE,
        "name": "example-probe-000000000010",
        "uid": RUN_CREATED_PROBE_UID,
    }


def replacement_probe_object() -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": "example-probe-000000000010",
            "namespace": NAMESPACE,
            "uid": REPLACEMENT_PROBE_UID,
        },
        "spec": {"containers": [{"name": "example-probe", "image": "example.invalid/probe:1.0"}]},
    }


def test_successful_cleanup_closes_the_run() -> None:
    baseline, live_objects = verification_fixture()
    lock = FakeLock()

    result = execute_verification(baseline, live_objects, lock)

    assert result.passed is True
    assert result.closed is True
    assert result.state == "closed"
    assert EXPECTED_CHECKS <= check_names(result.passed_checks)
    assert list(result.failed_checks) == []
    assert lock.events == ["delete", "confirm"]

    unconfirmed_baseline, unconfirmed_live_objects = verification_fixture()
    unconfirmed_lock = FakeLock(confirmation=False)
    unconfirmed = execute_verification(
        unconfirmed_baseline,
        unconfirmed_live_objects,
        unconfirmed_lock,
    )
    assert unconfirmed.closed is False
    assert "lock_absence_confirmation" in check_names(unconfirmed.failed_checks)
    assert unconfirmed_lock.events == ["delete", "confirm"]


def test_recovery_result_is_structured() -> None:
    baseline, live_objects = verification_fixture()
    residual = run_owned_network_policy()
    live_objects.append(residual)
    find_object(live_objects, "Role", "example-role")["metadata"]["uid"] = (
        "00000000-0000-0000-0000-000000000402"
    )
    mismatched_measurements = measurement_outcomes(application_status=204)
    mismatched_measurements["kubernetes-api-control"]["outcome"] = "closed"
    unconverged = converged_deployment()
    unconverged["example-web"]["timed_out"] = True
    lock = FakeLock()

    result = execute_verification(
        baseline,
        live_objects,
        lock,
        pending_operation_ids=[PENDING_OPERATION_ID],
        post_cleanup_measurements=mismatched_measurements,
        convergence=unconverged,
    )

    assert result.passed is False
    assert result.closed is False
    assert result.run_id == RUN_ID
    assert result.state == "recovery-required"
    assert isinstance(result.manual_recovery_required, bool)
    assert PENDING_OPERATION_ID in {str(item) for item in result.pending_operation_ids}
    assert any(
        object_ref_matches(reference, "NetworkPolicy", "example-run-policy")
        and reference.get("namespace") == NAMESPACE
        and reference.get("uid") == residual["metadata"]["uid"]
        for reference in as_plain(result.residual_objects)
    )
    failed_checks = check_names(result.failed_checks)
    assert "run_owned_absence" in failed_checks
    assert "residual_run_labels" in failed_checks
    assert "pending_operations" in failed_checks
    assert "baseline_uid_preservation" in failed_checks
    assert "measurement_equality" in failed_checks
    assert "convergence" in failed_checks
    assert lock.events == []


def test_rollout_revision_metadata_does_not_cause_a_false_failure() -> None:
    baseline, live_objects = verification_fixture()
    deployment = find_object(live_objects, "Deployment", "example-web")
    deployment["metadata"]["annotations"]["deployment.kubernetes.io/revision"] = "3"
    deployment["metadata"]["resourceVersion"] = "1199"
    deployment["metadata"]["generation"] = 6
    deployment["status"]["observedGeneration"] = 6
    deployment["status"]["readyReplicas"] = 1
    lock = FakeLock()

    result = execute_verification(
        baseline,
        live_objects,
        lock,
        convergence=converged_deployment(observed_generation=6),
    )

    assert result.passed is True
    assert result.closed is True
    assert "typed_desired_state" in check_names(result.passed_checks)
    assert "typed_desired_state" not in check_names(result.failed_checks)


def test_new_unowned_baseline_kind_object_blocks_completion() -> None:
    baseline, live_objects = verification_fixture()
    external_policy = external_network_policy()
    live_objects.append(external_policy)
    lock = FakeLock()

    result = execute_verification(baseline, live_objects, lock)

    assert result.passed is False
    assert result.closed is False
    assert "new_unowned_baseline_objects" in check_names(result.failed_checks)
    serialized = json.dumps(as_plain(result), sort_keys=True, default=str)
    assert "example-external-policy" in serialized
    assert any(kubernetes_object is external_policy for kubernetes_object in live_objects)
    assert lock.events == []


def test_external_drift_resolves_through_repeated_recovery() -> None:
    baseline, live_objects = verification_fixture()
    drifted_policy = find_object(live_objects, "NetworkPolicy", "example-policy")
    drifted_policy["spec"]["egress"][0]["ports"][0]["port"] = 9090
    lock = FakeLock()

    blocked = execute_verification(baseline, live_objects, lock)

    assert blocked.passed is False
    assert blocked.closed is False
    assert "typed_desired_state" in check_names(blocked.failed_checks)
    assert any(kubernetes_object is drifted_policy for kubernetes_object in live_objects)
    assert lock.events == []

    restored_live_objects = flatten_inventory(load_inventory())
    restored_live_objects.append(lock_object())
    resolved = execute_verification(baseline, restored_live_objects, lock)

    assert resolved.passed is True
    assert resolved.closed is True
    assert lock.events == ["delete", "confirm"]


def test_replaced_run_owned_object_blocks_completion() -> None:
    baseline, live_objects = verification_fixture()
    live_objects.append(replacement_probe_object())
    lock = FakeLock()

    result = execute_verification(
        baseline,
        live_objects,
        lock,
        journaled_objects=[journaled_probe_reference()],
    )

    assert result.passed is False
    assert result.closed is False
    assert "journaled_object_replacement" in check_names(result.failed_checks)
    serialized = json.dumps(as_plain(result), sort_keys=True, default=str)
    assert "example-probe-000000000010" in serialized
    assert REPLACEMENT_PROBE_UID in serialized
    assert lock.events == []


def test_semantic_drift_blocks_completion() -> None:
    baseline, live_objects = verification_fixture()
    deployment = find_object(live_objects, "Deployment", "example-web")
    deployment["spec"]["template"]["spec"]["hostPID"] = True
    lock = FakeLock()

    result = execute_verification(baseline, live_objects, lock)

    assert result.passed is False
    assert result.closed is False
    assert "typed_desired_state" in check_names(result.failed_checks)
    assert any(
        object_ref_matches(as_plain(difference).get("object_ref", {}), "Deployment", "example-web")
        and as_plain(difference).get("field_path") == "/spec/template/spec/hostPID"
        for difference in result.differences
    )
    assert lock.events == []
