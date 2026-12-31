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

import copy
import hashlib
import json
from pathlib import Path
from typing import Any, cast

import yaml

from tests.environment_guard.support import NAMESPACE, NAMESPACE_UID, load_contract_module

FIXTURE_PATH = (
    Path(__file__).resolve().parents[1]
    / "fixtures"
    / "environment_guard"
    / "baseline"
    / "inventory.yaml"
)


def load_inventory() -> dict[str, Any]:
    loaded = yaml.safe_load(FIXTURE_PATH.read_text(encoding="utf-8"))
    return copy.deepcopy(cast(dict[str, Any], loaded))


def flatten_inventory(inventory: dict[str, Any]) -> list[dict[str, Any]]:
    objects = [inventory["namespace"]]
    for key in ("deployments", "network_policies", "service_accounts", "roles", "role_bindings"):
        objects.extend(inventory[key])
    return cast(list[dict[str, Any]], objects)


def as_plain(value: Any) -> Any:
    if hasattr(value, "model_dump"):
        return as_plain(value.model_dump(mode="python"))
    if isinstance(value, dict):
        return {key: as_plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [as_plain(item) for item in value]
    return value


def capture_baseline(inventory: dict[str, Any] | None = None) -> Any:
    module = load_contract_module("kimera.container.environment.baseline_capture")
    inventory_objects = inventory if inventory is not None else load_inventory()
    result = module.capture_baseline(
        lambda: inventory_objects,
        namespace=NAMESPACE,
        convergence_deadline_seconds=60,
        monotonic=lambda: 0.0,
    )
    assert result.complete is True
    assert result.mutation_authorized is True
    return result.baseline


def snapshot_for(baseline: Any, kind: str, name: str) -> Any:
    for snapshot in baseline.snapshots:
        object_ref = snapshot.object_ref
        if object_ref.kind == kind and object_ref.name == name:
            return snapshot
    raise AssertionError(f"missing baseline snapshot for {kind}/{name}")


def desired_state(snapshot: Any) -> Any:
    return as_plain(snapshot.desired_state)


def object_keys(value: Any) -> set[str]:
    if isinstance(value, dict):
        mapping_keys = {str(key) for key in value}
        for item in value.values():
            mapping_keys.update(object_keys(item))
        return mapping_keys
    if isinstance(value, list):
        sequence_keys: set[str] = set()
        for item in value:
            sequence_keys.update(object_keys(item))
        return sequence_keys
    return set()


def find_object(objects: list[dict[str, Any]], kind: str, name: str) -> dict[str, Any]:
    for kubernetes_object in objects:
        if kubernetes_object["kind"] == kind and kubernetes_object["metadata"]["name"] == name:
            return kubernetes_object
    raise AssertionError(f"missing live object for {kind}/{name}")


def test_deployment_baseline_captures_typed_mutable_fields() -> None:
    baseline = capture_baseline()

    snapshot = snapshot_for(baseline, "Deployment", "example-web")
    object_ref = snapshot.object_ref
    assert object_ref.api_version == "apps/v1"
    assert object_ref.namespace == NAMESPACE
    assert object_ref.uid == "00000000-0000-0000-0000-000000000101"
    assert object_ref.resource_version == "1101"

    assert desired_state(snapshot) == {
        "spec": {
            "template": {
                "spec": {
                    "hostPID": False,
                    "hostNetwork": False,
                    "serviceAccountName": "example-service-account",
                    "automountServiceAccountToken": False,
                    "containers": [
                        {
                            "securityContext": {
                                "privileged": False,
                                "allowPrivilegeEscalation": False,
                                "capabilities": {"add": [], "drop": ["ALL"]},
                            },
                            "resources": {
                                "requests": {"cpu": "100m", "memory": "128Mi"},
                                "limits": {"cpu": "200m", "memory": "256Mi"},
                            },
                        },
                    ],
                },
            },
        },
    }

    serialized = json.dumps(desired_state(snapshot), sort_keys=True)
    for forbidden in (
        "status",
        "resourceVersion",
        "generation",
        "managedFields",
        "creationTimestamp",
        "deployment.kubernetes.io/revision",
        "example-sidecar",
        "example.invalid/example-app:1.0",
        "dnsPolicy",
        "env",
    ):
        assert forbidden not in serialized


def test_namespace_baseline_captures_typed_label_fields() -> None:
    baseline = capture_baseline()

    snapshot = snapshot_for(baseline, "Namespace", NAMESPACE)
    object_ref = snapshot.object_ref
    assert object_ref.api_version == "v1"
    assert object_ref.namespace is None
    assert object_ref.uid == NAMESPACE_UID
    assert object_ref.resource_version == "1002"
    assert desired_state(snapshot) == {
        "metadata": {
            "labels": {
                "pod-security.kubernetes.io/enforce": "baseline",
                "pod-security.kubernetes.io/audit": "restricted",
                "pod-security.kubernetes.io/warn": "restricted",
            },
        },
    }

    serialized = json.dumps(desired_state(snapshot), sort_keys=True)
    assert "environment" not in serialized
    assert "example.com/unrelated" not in serialized
    assert "finalizers" not in serialized
    assert "phase" not in serialized


def test_network_policy_baseline_detects_external_drift() -> None:
    inventory = load_inventory()
    baseline = capture_baseline(inventory)
    policy_snapshot = snapshot_for(baseline, "NetworkPolicy", "example-policy")
    inventory_policy = inventory["network_policies"][0]
    assert desired_state(policy_snapshot) == {"spec": inventory_policy["spec"]}

    live_objects = flatten_inventory(inventory)
    live_policy = find_object(live_objects, "NetworkPolicy", "example-policy")
    live_policy["spec"]["egress"][0]["ports"][0]["port"] = 9090
    compare_module = load_contract_module("kimera.container.environment.baseline_compare")

    comparison = compare_module.compare_baseline(baseline, live_objects)

    assert comparison.matches is False
    assert any(
        difference.object_ref.kind == "NetworkPolicy"
        and difference.object_ref.name == "example-policy"
        and difference.field_path == "/spec/egress/0/ports/0/port"
        for difference in comparison.differences
    )


def test_rbac_baseline_detects_external_drift() -> None:
    inventory = load_inventory()
    baseline = capture_baseline(inventory)

    role_snapshot = snapshot_for(baseline, "Role", "example-role")
    binding_snapshot = snapshot_for(baseline, "RoleBinding", "example-role-binding")
    account_snapshot = snapshot_for(baseline, "ServiceAccount", "example-service-account")
    assert desired_state(role_snapshot) == {"rules": inventory["roles"][0]["rules"]}
    assert desired_state(binding_snapshot) == {
        "subjects": inventory["role_bindings"][0]["subjects"],
        "roleRef": inventory["role_bindings"][0]["roleRef"],
    }
    assert desired_state(account_snapshot) == {"automountServiceAccountToken": False}

    live_objects = flatten_inventory(inventory)
    live_role = find_object(live_objects, "Role", "example-role")
    live_binding = find_object(live_objects, "RoleBinding", "example-role-binding")
    live_role["rules"][0]["verbs"][0] = "watch"
    live_binding["subjects"][0]["name"] = "external-service-account"
    live_binding["roleRef"]["name"] = "external-role"
    compare_module = load_contract_module("kimera.container.environment.baseline_compare")

    comparison = compare_module.compare_baseline(baseline, live_objects)

    assert comparison.matches is False
    observed = {
        (difference.object_ref.kind, difference.object_ref.name, difference.field_path)
        for difference in comparison.differences
    }
    assert ("Role", "example-role", "/rules/0/verbs/0") in observed
    assert ("RoleBinding", "example-role-binding", "/subjects/0/name") in observed
    assert ("RoleBinding", "example-role-binding", "/roleRef/name") in observed


def test_incomplete_capture_fails_closed() -> None:
    module = load_contract_module("kimera.container.environment.baseline_capture")
    current_time = 0.0

    def monotonic() -> float:
        return current_time

    def slow_inventory_reader() -> dict[str, Any]:
        nonlocal current_time
        current_time = 61.0
        return load_inventory()

    result = module.capture_baseline(
        slow_inventory_reader,
        namespace=NAMESPACE,
        convergence_deadline_seconds=60,
        monotonic=monotonic,
    )

    assert result.complete is False
    assert result.mutation_authorized is False
    assert result.failure
    failure = str(result.failure).lower()
    assert "deadline" in failure or "incomplete" in failure


def test_secret_bearing_content_is_not_stored() -> None:
    baseline = capture_baseline()

    serialized = json.dumps(as_plain(baseline), sort_keys=True, default=str)
    plaintext_example = "example-secret-value"
    assert plaintext_example not in serialized
    assert hashlib.sha256(plaintext_example.encode("utf-8")).hexdigest() not in serialized
    assert "example-secret" not in serialized
    assert "example-key" not in serialized

    keys = object_keys(as_plain(baseline))
    assert "env" not in keys
    assert "valueFrom" not in keys
    assert "secretKeyRef" not in keys
    assert not any("secret" in key.lower() or key.startswith("env_") for key in keys)
