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

import pytest

from tests.environment_guard.support import NAMESPACE, RUN_ID, load_contract_module
from tests.environment_guard.test_write_classes import (
    MANAGED_BY_LABEL,
    RUN_ID_LABEL,
    build_mutation_harness,
    run_owned_manifest,
)

OTHER_RUN_ID = "00000000-0000-0000-0000-000000000011"
DEPLOYMENT = "existing-deployment"
APPROVED_DEPLOYMENT_ROOTS = (
    "/spec/template/spec/hostPID",
    "/spec/template/spec/hostNetwork",
    "/spec/template/spec/serviceAccountName",
    "/spec/template/spec/automountServiceAccountToken",
    "/spec/template/spec/containers/0/securityContext",
    "/spec/template/spec/containers/0/resources",
)


def preexisting_manifest(kind: str, name: str, *, api_version: str = "v1") -> dict[str, Any]:
    manifest = run_owned_manifest(kind, name, api_version=api_version)
    del manifest["metadata"]["labels"][RUN_ID_LABEL]
    return manifest


def deployment_manifest(container_count: int = 1) -> dict[str, Any]:
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": DEPLOYMENT, "namespace": NAMESPACE},
        "spec": {
            "template": {
                "spec": {
                    "containers": [
                        {"name": f"example-container-{index}", "image": "example.invalid/image:1"}
                        for index in range(container_count)
                    ],
                },
            },
        },
    }


def seed_deployment(harness: Any, container_count: int = 1) -> None:
    harness.transport.seed(
        deployment_manifest(container_count),
        uid="preexisting-deployment-uid",
        resource_version="11",
    )


def deployment_effect(harness: Any, path: str) -> Any:
    patch = ({"op": "add", "path": path, "value": True},)
    deployment_ref = harness.ref(api_version="apps/v1", kind="Deployment", name=DEPLOYMENT)
    return harness.effect(action="patch_deployment", object_ref=deployment_ref, patch=patch)


def assert_deployment_patch_denied(path: str, *, container_count: int = 1) -> None:
    harness = build_mutation_harness(budget_units=1)
    seed_deployment(harness, container_count)
    denied_error = harness.mutation_module.MutationDeniedError

    with pytest.raises(denied_error):
        effect = deployment_effect(harness, path)
        operation = harness.writer.begin_operation("mutate_deployment", [effect])
        operation.patch_deployment(effect)

    assert not any(event.startswith("api:patch-deployment") for event in harness.events)
    assert not any(event.startswith("budget:") for event in harness.events)


def assert_deployment_patch_allowed(path: str) -> None:
    harness = build_mutation_harness(budget_units=1)
    seed_deployment(harness)
    effect = deployment_effect(harness, path)

    operation = harness.writer.begin_operation("mutate_deployment", [effect])
    operation.patch_deployment(effect)
    operation.complete()

    assert f"api:patch-deployment:{DEPLOYMENT}" in harness.events


def test_pre_existing_deletion_is_denied() -> None:
    harness = build_mutation_harness()
    denied_error = harness.mutation_module.MutationDeniedError
    preexisting_policy = preexisting_manifest(
        "NetworkPolicy", "pre-existing-policy", api_version="networking.k8s.io/v1"
    )
    harness.transport.seed(preexisting_policy, uid="pre-existing-policy-uid", resource_version="5")
    policy_ref = harness.ref(
        api_version="networking.k8s.io/v1", kind="NetworkPolicy", name="pre-existing-policy"
    )
    delete_preexisting = harness.effect(action="delete_owned_object", object_ref=policy_ref)

    with pytest.raises(denied_error):
        operation = harness.writer.begin_operation(
            "mutate_network_policy", [delete_preexisting], recovery=True
        )
        operation.delete_owned_object(delete_preexisting)

    assert "api:delete:NetworkPolicy/pre-existing-policy" not in harness.events

    run_owned_policy = run_owned_manifest(
        "NetworkPolicy", "run-owned-policy", api_version="networking.k8s.io/v1"
    )
    harness.transport.seed(run_owned_policy, uid="run-owned-policy-uid", resource_version="6")
    run_owned_ref = harness.ref(
        api_version="networking.k8s.io/v1", kind="NetworkPolicy", name="run-owned-policy"
    )
    delete_run_owned = harness.effect(action="delete_owned_object", object_ref=run_owned_ref)
    operation = harness.writer.begin_operation(
        "mutate_network_policy", [delete_run_owned], recovery=True
    )
    operation.delete_owned_object(delete_run_owned)
    operation.complete()
    assert "api:delete:NetworkPolicy/run-owned-policy" in harness.events

    seed_deployment(harness)
    effect = deployment_effect(harness, "/spec/template/spec/hostNetwork")
    operation = harness.writer.begin_operation("mutate_deployment", [effect])
    operation.patch_deployment(effect)
    operation.complete()
    assert f"api:patch-deployment:{DEPLOYMENT}" in harness.events

    preexisting_configmap = preexisting_manifest("ConfigMap", "ineligible-object")
    harness.transport.seed(
        preexisting_configmap, uid="pre-existing-configmap-uid", resource_version="8"
    )
    configmap_ref = harness.ref(api_version="v1", kind="ConfigMap", name="ineligible-object")
    delete_ineligible = harness.effect(action="delete_owned_object", object_ref=configmap_ref)
    with pytest.raises(denied_error):
        operation = harness.writer.begin_operation(
            "mutate_network_policy", [delete_ineligible], recovery=True
        )
        operation.delete_owned_object(delete_ineligible)
    assert "api:delete:ConfigMap/ineligible-object" not in harness.events


def test_event_collection_deletion_is_always_denied() -> None:
    harness = build_mutation_harness(families={"mutate_namespace"})
    denied_error = harness.mutation_module.MutationDeniedError
    events_ref = harness.ref(api_version="v1", kind="Event", name="events")
    delete_events = harness.effect(action="delete_collection", object_ref=events_ref)

    with pytest.raises(denied_error):
        harness.writer.begin_operation("mutate_namespace", [delete_events])

    assert not any(event.startswith("api:") for event in harness.events)
    assert not any(event.startswith(("budget:", "lock:")) for event in harness.events)
    assert harness.journal.intents == []


def test_existing_object_conflict_is_not_adoption() -> None:
    harness = build_mutation_harness(budget_units=1)
    conflict_error = harness.mutation_module.MutationConflictError
    preexisting = preexisting_manifest(
        "NetworkPolicy", "conflicting-policy", api_version="networking.k8s.io/v1"
    )
    harness.transport.seed(preexisting, uid="pre-existing-uid", resource_version="3")
    manifest = run_owned_manifest(
        "NetworkPolicy", "conflicting-policy", api_version="networking.k8s.io/v1"
    )
    policy_ref = harness.ref(
        api_version="networking.k8s.io/v1", kind="NetworkPolicy", name="conflicting-policy"
    )
    effect = harness.effect(action="create_owned_object", object_ref=policy_ref, body=manifest)

    operation = harness.writer.begin_operation("mutate_network_policy", [effect])
    with pytest.raises(conflict_error):
        operation.create_owned_object(effect)

    assert harness.events == [
        "policy:experiment:mutate_network_policy",
        "budget:reserve:1",
        "lock:acquire",
        "journal:intent",
        "api:create:NetworkPolicy/conflicting-policy",
        "journal:failed",
        "lock:release",
    ]
    assert len(harness.journal.failed) == 1
    assert not harness.lock.recovery_required
    assert not any(event.startswith(("api:delete:", "api:replace:")) for event in harness.events)
    stored = harness.transport.objects[("NetworkPolicy", NAMESPACE, "conflicting-policy")]
    assert stored["metadata"]["uid"] == "pre-existing-uid"
    assert RUN_ID_LABEL not in stored["metadata"]["labels"]


def test_composite_conflict_after_partial_writes_requires_recovery() -> None:
    harness = build_mutation_harness(budget_units=3)
    conflict_error = harness.mutation_module.MutationConflictError
    denied_error = harness.mutation_module.MutationDeniedError
    preexisting = preexisting_manifest("Pod", "second-object")
    harness.transport.seed(preexisting, uid="pre-existing-pod-uid", resource_version="4")
    names = ["first-object", "second-object", "third-object"]
    refs = [harness.ref(api_version="v1", kind="Pod", name=name) for name in names]
    manifests = [run_owned_manifest("Pod", name) for name in names]
    effects = [
        harness.effect(action="create_owned_object", object_ref=ref, body=manifest)
        for ref, manifest in zip(refs, manifests, strict=True)
    ]

    operation = harness.writer.begin_operation("mutate_rbac", effects)
    operation.create_owned_object(effects[0])
    with pytest.raises(conflict_error):
        operation.create_owned_object(effects[1])
    with pytest.raises((denied_error, conflict_error)):
        operation.create_owned_object(effects[2])

    assert harness.events[:10] == [
        "policy:experiment:mutate_rbac",
        "budget:reserve:3",
        "lock:acquire",
        "journal:intent",
        "journal:intent",
        "journal:intent",
        "api:create:Pod/first-object",
        "journal:applied",
        "api:create:Pod/second-object",
        "journal:failed",
    ]
    assert "api:create:Pod/third-object" not in harness.events
    assert harness.lock.recovery_required
    assert "lock:recovery-required" in harness.events[10:]


def test_probe_object_uses_run_ownership() -> None:
    probe_module = load_contract_module("kimera.container.validation.netpol_probe")
    first = probe_module.build_probe_pod_manifest(namespace=NAMESPACE, run_id=RUN_ID)
    second = probe_module.build_probe_pod_manifest(namespace=NAMESPACE, run_id=OTHER_RUN_ID)
    first_metadata = first["metadata"]
    first_name = first_metadata["name"]
    labels = first_metadata["labels"]

    assert first_name != "kimera-netpol-probe"
    assert first_name != second["metadata"]["name"]
    assert len(first_name) <= 63
    assert labels[MANAGED_BY_LABEL] == "kimera"
    assert labels[RUN_ID_LABEL] == RUN_ID

    fixed_preexisting = preexisting_manifest("Pod", "kimera-netpol-probe")
    assert first_name != fixed_preexisting["metadata"]["name"]
    assert fixed_preexisting["metadata"]["labels"].get(RUN_ID_LABEL) != RUN_ID

    harness = build_mutation_harness(budget_units=1)
    pod_ref = harness.ref(api_version="v1", kind="Pod", name=first_name)
    effect = harness.effect(action="create_owned_object", object_ref=pod_ref, body=first)
    operation = harness.writer.begin_operation("run_probe_pod", [effect])
    operation.create_owned_object(effect)
    operation.complete()

    written = harness.transport.created_manifests[0]
    assert written["metadata"]["name"] == first_name
    assert written["metadata"]["labels"][RUN_ID_LABEL] == RUN_ID


def test_unsupported_deployment_patch_path_is_denied() -> None:
    for path in APPROVED_DEPLOYMENT_ROOTS:
        assert_deployment_patch_allowed(path)
    assert_deployment_patch_allowed(
        "/spec/template/spec/containers/0/securityContext/capabilities/add"
    )
    assert_deployment_patch_allowed("/spec/template/spec/containers/0/resources/limits/cpu")

    denied_paths = (
        "/spec/template/spec/securityContext",
        "/spec/template/spec/hostPIDEvil",
        "/spec/template/spec/containers/0/securityContextEvil",
        "/spec/template/spec/containers/0/securityContext~0",
        "/spec/template/spec/containers/0/securityContext~1",
        "/spec/template/spec/containers/0/resourcesEvil",
        "/spec/template/spec/containers/0",
        "/spec/template/spec/containers",
        "/metadata/labels/example",
    )
    for path in denied_paths:
        assert_deployment_patch_denied(path)

    namespace_paths = (
        "/metadata/labels/pod-security.kubernetes.io~1enforce",
        "/metadata/labels/pod-security.kubernetes.io~1audit",
        "/metadata/labels/pod-security.kubernetes.io~1warn",
    )
    for path in namespace_paths:
        harness = build_mutation_harness(budget_units=1)
        namespace_ref = harness.ref(
            api_version="v1", kind="Namespace", name=NAMESPACE, namespace=None, scope="cluster"
        )
        patch = ({"op": "add", "path": path, "value": "restricted"},)
        effect = harness.effect(
            action="patch_namespace_labels", object_ref=namespace_ref, patch=patch
        )
        operation = harness.writer.begin_operation("mutate_namespace", [effect])
        operation.patch_namespace_labels(effect)
        operation.complete()
        assert "api:patch-namespace-labels" in harness.events

    denied_namespace_paths = (
        "/metadata/labels/pod-security.kubernetes.io/enforce",
        "/metadata/labels/pod-security.kubernetes.io~1enforce/extra",
        "/metadata/labels/pod-security.kubernetes.io~1enforcex",
        "/metadata/labels/pod-security.kubernetes.io~2enforce",
        "/metadata/labels/pod-security.kubernetes.io~01enforce",
    )
    for path in denied_namespace_paths:
        harness = build_mutation_harness(budget_units=1)
        denied_error = harness.mutation_module.MutationDeniedError
        namespace_ref = harness.ref(
            api_version="v1", kind="Namespace", name=NAMESPACE, namespace=None, scope="cluster"
        )
        patch = ({"op": "add", "path": path, "value": "restricted"},)
        with pytest.raises(denied_error):
            effect = harness.effect(
                action="patch_namespace_labels", object_ref=namespace_ref, patch=patch
            )
            operation = harness.writer.begin_operation("mutate_namespace", [effect])
            operation.patch_namespace_labels(effect)
        assert "api:patch-namespace-labels" not in harness.events
        assert not any(event.startswith("budget:") for event in harness.events)


def test_container_index_other_than_zero_is_denied() -> None:
    denied_paths = (
        "/spec/template/spec/containers/1/securityContext",
        "/spec/template/spec/containers/2/resources",
        "/spec/template/spec/containers/-/securityContext",
        "/spec/template/spec/containers/*/securityContext",
        "/spec/template/spec/containers/00/securityContext",
        "/spec/template/spec/containers/01/securityContext",
        "/spec/template/spec/containers/0~0/securityContext",
    )
    for path in denied_paths:
        assert_deployment_patch_denied(path, container_count=2)

    assert_deployment_patch_denied(
        "/spec/template/spec/containers/0/securityContext", container_count=0
    )


def test_family_absent_from_profile_is_denied() -> None:
    harness = build_mutation_harness(families={"mutate_deployment"})
    denied_error = harness.mutation_module.MutationDeniedError
    account_ref = harness.ref(api_version="v1", kind="ServiceAccount", name="rbac-account")
    effect = harness.effect(
        action="create_owned_object",
        object_ref=account_ref,
        body=run_owned_manifest("ServiceAccount", "rbac-account"),
    )

    with pytest.raises(denied_error):
        harness.writer.begin_operation("mutate_rbac", [effect])

    assert not any(
        event.startswith(("budget:", "lock:", "journal:", "api:")) for event in harness.events
    )
    assert harness.budget.remaining == 10
    assert harness.journal.intents == []
