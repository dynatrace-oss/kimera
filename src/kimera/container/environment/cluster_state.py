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

from typing import Any, NamedTuple

from kubernetes import client
from kubernetes.client import V1DeleteOptions, V1Preconditions

from ..mutation.write_handlers import object_ref_from_manifest


class _ResourceBinding(NamedTuple):
    api_version: str
    kind: str
    api_attribute: str
    resource: str
    namespaced: bool


_BINDINGS = (
    _ResourceBinding("v1", "Namespace", "v1", "namespace", False),
    _ResourceBinding("apps/v1", "Deployment", "apps_v1", "deployment", True),
    _ResourceBinding(
        "networking.k8s.io/v1", "NetworkPolicy", "networking_v1", "network_policy", True
    ),
    _ResourceBinding("v1", "ServiceAccount", "v1", "service_account", True),
    _ResourceBinding("rbac.authorization.k8s.io/v1", "Role", "rbac_v1", "role", True),
    _ResourceBinding(
        "rbac.authorization.k8s.io/v1", "RoleBinding", "rbac_v1", "role_binding", True
    ),
    _ResourceBinding("v1", "Pod", "v1", "pod", True),
    _ResourceBinding("v1", "ConfigMap", "v1", "config_map", True),
)
_BINDING_BY_TYPE = {(binding.api_version, binding.kind): binding for binding in _BINDINGS}


class KubernetesClusterState:
    """Expose the recovery cluster port through the explicitly selected Kubernetes client."""

    def __init__(self, kubernetes_client: Any, *, namespace: str) -> None:
        """Bind the adapter to one authorized namespace."""
        if getattr(kubernetes_client, "namespace", namespace) != namespace:
            raise ValueError("client namespace does not match the recovery namespace")
        self._client = kubernetes_client
        self._namespace = namespace

    def list_objects(self, namespace: str) -> list[dict[str, Any]]:
        """List every approved object kind in the authorized namespace."""
        if namespace != self._namespace:
            raise ValueError("inventory namespace differs from the authorized namespace")
        objects: list[dict[str, Any]] = []
        namespace_object = self.get_object("v1", "Namespace", None, namespace)
        if namespace_object is not None:
            objects.append(namespace_object)
        for binding in _BINDINGS:
            if not binding.namespaced:
                continue
            api = getattr(self._client, binding.api_attribute)
            list_method = getattr(api, _method_name("list", binding))
            response = _as_dict(list_method(namespace=namespace))
            items = response.get("items")
            if not isinstance(items, list):
                raise ValueError(f"{binding.kind} inventory response is malformed")
            for item in items:
                objects.append(_normalise_item(item, binding, namespace))
        return objects

    def get_object(
        self, api_version: str, kind: str, namespace: str | None, name: str
    ) -> dict[str, Any] | None:
        """Read one approved object, returning None when it is absent."""
        binding = self._binding(api_version, kind, namespace)
        api = getattr(self._client, binding.api_attribute)
        read_method = getattr(api, _method_name("read", binding))
        kwargs: dict[str, Any] = {"name": name}
        if binding.namespaced:
            kwargs["namespace"] = namespace
        try:
            return _normalise_item(_as_dict(read_method(**kwargs)), binding, namespace)
        except Exception as error:
            if _status(error) == 404:
                return None
            raise

    def delete_object(
        self,
        api_version: str,
        kind: str,
        namespace: str | None,
        name: str,
        expected_uid: str | None = None,
    ) -> bool:
        """Delete one object with live UID and resourceVersion preconditions.

        A live object whose UID differs from ``expected_uid`` is left in place.
        """
        binding = self._binding(api_version, kind, namespace)
        live = self.get_object(api_version, kind, namespace, name)
        if live is None:
            return False
        metadata = live.get("metadata")
        object_metadata = metadata if isinstance(metadata, dict) else {}
        uid = object_metadata.get("uid")
        resource_version = object_metadata.get("resourceVersion")
        if not isinstance(uid, str) or not uid:
            raise ValueError("live object lacks a UID delete precondition")
        if expected_uid is not None and uid != expected_uid:
            return False
        if not isinstance(resource_version, str) or not resource_version:
            raise ValueError("live object lacks a resourceVersion delete precondition")
        preconditions = V1Preconditions(uid=uid, resource_version=resource_version)
        api = getattr(self._client, binding.api_attribute)
        delete_method = getattr(api, _method_name("delete", binding))
        kwargs: dict[str, Any] = {
            "name": name,
            "body": V1DeleteOptions(preconditions=preconditions),
        }
        if binding.namespaced:
            kwargs["namespace"] = namespace
        try:
            delete_method(**kwargs)
        except Exception as error:
            if _status(error) == 404:
                return False
            raise
        return True

    def replace_object(self, manifest: dict[str, Any]) -> dict[str, Any]:
        """Replace one approved object with the supplied manifest."""
        object_ref = object_ref_from_manifest(manifest)
        if object_ref.api_version is None or object_ref.kind is None or object_ref.name is None:
            raise ValueError("replacement object identity is incomplete")
        binding = self._binding(object_ref.api_version, object_ref.kind, object_ref.namespace)
        api = getattr(self._client, binding.api_attribute)
        replace_method = getattr(api, _method_name("replace", binding))
        kwargs: dict[str, Any] = {"name": object_ref.name, "body": manifest}
        if binding.namespaced:
            kwargs["namespace"] = object_ref.namespace
        return _normalise_item(_as_dict(replace_method(**kwargs)), binding, object_ref.namespace)

    def _binding(self, api_version: str, kind: str, namespace: str | None) -> _ResourceBinding:
        binding = _BINDING_BY_TYPE.get((api_version, kind))
        if binding is None:
            raise ValueError(f"unsupported recovery object type: {api_version} {kind}")
        if binding.namespaced and namespace != self._namespace:
            raise ValueError("object namespace differs from the authorized namespace")
        if not binding.namespaced and namespace is not None:
            raise ValueError("cluster-scoped recovery object cannot carry a namespace")
        return binding


def _method_name(verb: str, binding: _ResourceBinding) -> str:
    scope = "namespaced_" if binding.namespaced else ""
    return f"{verb}_{scope}{binding.resource}"


def _normalise_item(value: Any, binding: _ResourceBinding, namespace: str | None) -> dict[str, Any]:
    raw_item = _as_dict(value)
    if not raw_item:
        raise ValueError(f"{binding.kind} object response is malformed")
    item = dict(raw_item)
    item.setdefault("apiVersion", binding.api_version)
    item.setdefault("kind", binding.kind)
    metadata = item.get("metadata")
    if not isinstance(metadata, dict):
        raise ValueError(f"{binding.kind} object metadata is malformed")
    item["metadata"] = dict(metadata)
    if binding.namespaced:
        item["metadata"].setdefault("namespace", namespace)
    else:
        item["metadata"].pop("namespace", None)
    return item


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    sanitized = client.ApiClient().sanitize_for_serialization(value)
    return sanitized if isinstance(sanitized, dict) else {}


def _status(error: BaseException) -> int | None:
    status = getattr(error, "status", None)
    return status if isinstance(status, int) else None
