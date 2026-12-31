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

from copy import deepcopy
from types import SimpleNamespace
from typing import Any

import pytest
from kubernetes import client

from kimera.container.environment.baseline_documents import read_namespace_inventory
from kimera.container.environment.cluster_state import KubernetesClusterState
from kimera.container.environment.recovery_operations import (
    restore_typed_state,
    typed_state_replacement,
)
from kimera.domain.object_ref import ObjectRef, ObjectScope

NAMESPACE = "example"


class FakeApiError(Exception):
    def __init__(self, status: int) -> None:
        self.status = status
        super().__init__(status)


class FakeResourceApi:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.read_responses: dict[str, dict[str, Any]] = {}
        self.list_items: dict[str, list[dict[str, Any]]] = {}

    def __getattr__(self, method: str) -> Any:
        def invoke(**kwargs: Any) -> Any:
            self.calls.append((method, deepcopy(kwargs)))
            if method.startswith("list_"):
                return {"items": deepcopy(self.list_items.get(method, []))}
            if method.startswith("read_"):
                response = self.read_responses.get(method)
                if response is None:
                    raise FakeApiError(404)
                return deepcopy(response)
            if method.startswith("replace_"):
                return deepcopy(kwargs["body"])
            return {}

        return invoke


class FakeTransport:
    def __init__(self) -> None:
        self.namespace = NAMESPACE
        self.v1 = FakeResourceApi()
        self.apps_v1 = FakeResourceApi()
        self.networking_v1 = FakeResourceApi()
        self.rbac_v1 = FakeResourceApi()


def object_item(name: str) -> dict[str, Any]:
    return {"metadata": {"name": name, "uid": f"{name}-uid", "resourceVersion": "3"}}


def transport_with_inventory() -> FakeTransport:
    transport = FakeTransport()
    transport.v1.read_responses["read_namespace"] = {
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {"name": NAMESPACE, "uid": "namespace-uid", "resourceVersion": "1"},
    }
    seeds = {
        transport.v1: {
            "list_namespaced_service_account": [object_item("service-account")],
            "list_namespaced_pod": [object_item("pod")],
            "list_namespaced_config_map": [object_item("config-map")],
        },
        transport.apps_v1: {"list_namespaced_deployment": [object_item("deployment")]},
        transport.networking_v1: {
            "list_namespaced_network_policy": [object_item("network-policy")]
        },
        transport.rbac_v1: {
            "list_namespaced_role": [object_item("role")],
            "list_namespaced_role_binding": [object_item("role-binding")],
        },
    }
    for api, methods in seeds.items():
        api.list_items.update(methods)
    return transport


def test_inventory_covers_every_approved_kind_without_kubectl() -> None:
    transport = transport_with_inventory()
    adapter = KubernetesClusterState(transport, namespace=NAMESPACE)

    objects = adapter.list_objects(NAMESPACE)

    assert {item["kind"] for item in objects} == {
        "Namespace",
        "Deployment",
        "NetworkPolicy",
        "ServiceAccount",
        "Role",
        "RoleBinding",
        "Pod",
        "ConfigMap",
    }
    namespaced = [item for item in objects if item["kind"] != "Namespace"]
    assert all(item["metadata"]["namespace"] == NAMESPACE for item in namespaced)
    called_methods = {
        method
        for api in (
            transport.v1,
            transport.apps_v1,
            transport.networking_v1,
            transport.rbac_v1,
        )
        for method, _ in api.calls
    }
    assert "list_namespaced_network_policy" in called_methods
    assert "list_namespaced_role_binding" in called_methods
    assert not any(method.startswith("kubectl") for method in called_methods)


def test_delete_uses_live_uid_and_resource_version_preconditions() -> None:
    transport = transport_with_inventory()
    live = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": "run-owned",
            "namespace": NAMESPACE,
            "uid": "precondition-uid",
            "resourceVersion": "42",
        },
    }
    transport.networking_v1.read_responses["read_namespaced_network_policy"] = live
    adapter = KubernetesClusterState(transport, namespace=NAMESPACE)

    deleted = adapter.delete_object("networking.k8s.io/v1", "NetworkPolicy", NAMESPACE, "run-owned")

    assert deleted is True
    method, kwargs = transport.networking_v1.calls[-1]
    assert method == "delete_namespaced_network_policy"
    preconditions = kwargs["body"].preconditions
    assert preconditions.uid == "precondition-uid"
    assert preconditions.resource_version == "42"


def test_delete_skips_object_replaced_under_the_same_name() -> None:
    transport = transport_with_inventory()
    transport.networking_v1.read_responses["read_namespaced_network_policy"] = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": "run-owned",
            "namespace": NAMESPACE,
            "uid": "replacement-uid",
            "resourceVersion": "7",
        },
    }
    adapter = KubernetesClusterState(transport, namespace=NAMESPACE)

    deleted = adapter.delete_object(
        "networking.k8s.io/v1", "NetworkPolicy", NAMESPACE, "run-owned", expected_uid="journal-uid"
    )

    assert deleted is False
    assert not any(method.startswith("delete_") for method, _ in transport.networking_v1.calls)


def test_delete_fails_closed_without_identity_preconditions() -> None:
    transport = transport_with_inventory()
    transport.networking_v1.read_responses["read_namespaced_network_policy"] = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "run-owned", "namespace": NAMESPACE},
    }
    adapter = KubernetesClusterState(transport, namespace=NAMESPACE)

    with pytest.raises(ValueError, match="UID delete precondition"):
        adapter.delete_object("networking.k8s.io/v1", "NetworkPolicy", NAMESPACE, "run-owned")

    assert not any(method.startswith("delete_") for method, _ in transport.networking_v1.calls)


def test_restore_typed_state_merges_desired_state_before_replace() -> None:
    transport = transport_with_inventory()
    adapter = KubernetesClusterState(transport, namespace=NAMESPACE)
    reference = ObjectRef(
        api_version="apps/v1",
        kind="Deployment",
        name="application",
        namespace=NAMESPACE,
        scope=ObjectScope.NAMESPACED,
    )
    live = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "application", "namespace": NAMESPACE, "resourceVersion": "9"},
        "spec": {
            "template": {
                "spec": {
                    "hostNetwork": True,
                    "containers": [{"name": "application", "image": "busybox:1.36"}],
                }
            }
        },
    }
    desired = {"spec": {"template": {"spec": {"hostNetwork": False}}}}

    restore_typed_state(adapter, reference, live, desired)

    method, kwargs = transport.apps_v1.calls[-1]
    assert method == "replace_namespaced_deployment"
    replacement = kwargs["body"]
    pod_spec = replacement["spec"]["template"]["spec"]
    assert pod_spec["hostNetwork"] is False
    assert pod_spec["containers"] == [{"name": "application", "image": "busybox:1.36"}]
    assert replacement["metadata"]["resourceVersion"] == "9"


def test_read_namespace_inventory_restores_list_item_type_metadata() -> None:
    deployment = client.V1Deployment(
        metadata=client.V1ObjectMeta(
            name="application",
            namespace=NAMESPACE,
            uid="deployment-uid",
            resource_version="3",
        ),
        spec=client.V1DeploymentSpec(
            selector=client.V1LabelSelector(match_labels={"app": "application"}),
            template=client.V1PodTemplateSpec(
                metadata=client.V1ObjectMeta(labels={"app": "application"}),
                spec=client.V1PodSpec(
                    containers=[client.V1Container(name="application", image="busybox:1.36")]
                ),
            ),
        ),
    )
    namespace_object = client.V1Namespace(
        metadata=client.V1ObjectMeta(name=NAMESPACE, uid="namespace-uid", resource_version="1")
    )
    kubernetes_client = SimpleNamespace(
        v1=SimpleNamespace(
            read_namespace=lambda namespace: namespace_object,
            list_namespaced_service_account=lambda namespace: client.V1ServiceAccountList(items=[]),
        ),
        apps_v1=SimpleNamespace(
            list_namespaced_deployment=lambda namespace: client.V1DeploymentList(items=[deployment])
        ),
        networking_v1=SimpleNamespace(
            list_namespaced_network_policy=lambda namespace: client.V1NetworkPolicyList(items=[])
        ),
        rbac_v1=SimpleNamespace(
            list_namespaced_role=lambda namespace: client.V1RoleList(items=[]),
            list_namespaced_role_binding=lambda namespace: client.V1RoleBindingList(items=[]),
        ),
    )

    inventory = read_namespace_inventory(kubernetes_client, NAMESPACE)

    assert inventory["deployments"][0]["apiVersion"] == "apps/v1"
    assert inventory["deployments"][0]["kind"] == "Deployment"
    assert inventory["deployments"][0]["metadata"]["name"] == "application"


def test_typed_state_replacement_restores_only_controlled_deployment_fields() -> None:
    live = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "application", "namespace": NAMESPACE, "resourceVersion": "9"},
        "spec": {
            "template": {
                "spec": {
                    "hostNetwork": True,
                    "serviceAccountName": "exploit-service-account",
                    "containers": [
                        {
                            "name": "application",
                            "image": "busybox:1.36",
                            "command": ["sleep", "300"],
                            "securityContext": {"privileged": True},
                            "resources": {},
                        }
                    ],
                }
            }
        },
    }
    desired = {
        "spec": {
            "template": {
                "spec": {
                    "serviceAccountName": "original-service-account",
                    "containers": [
                        {
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "privileged": False,
                            },
                            "resources": {"requests": {"cpu": "10m", "memory": "32Mi"}},
                        }
                    ],
                }
            }
        }
    }

    replacement = typed_state_replacement(live, desired)

    pod_spec = replacement["spec"]["template"]["spec"]
    container = pod_spec["containers"][0]
    assert "hostNetwork" not in pod_spec
    assert pod_spec["serviceAccountName"] == "original-service-account"
    assert container["name"] == "application"
    assert container["image"] == "busybox:1.36"
    assert container["command"] == ["sleep", "300"]
    assert container["securityContext"] == {
        "allowPrivilegeEscalation": False,
        "privileged": False,
    }
    assert container["resources"] == {"requests": {"cpu": "10m", "memory": "32Mi"}}
