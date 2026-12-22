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

import inspect
import re
from collections.abc import Callable
from typing import Any

from kubernetes import client
from kubernetes.client import V1DeleteOptions, V1Preconditions
from kubernetes.client.rest import ApiException

from kimera.domain.mutation import EffectSpec, MutationDeniedError
from kimera.domain.object_ref import ObjectRef, ObjectScope

JSON_PATCH_CONTENT_TYPE = "application/json-patch+json"

# kind: (transport attribute, namespaced)
_RESOURCE_APIS = {
    "Pod": ("v1", True),
    "ServiceAccount": ("v1", True),
    "ConfigMap": ("v1", True),
    "NetworkPolicy": ("networking_v1", True),
    "Role": ("rbac_v1", True),
    "RoleBinding": ("rbac_v1", True),
    "DaemonSet": ("apps_v1", True),
    "Deployment": ("apps_v1", True),
    "Namespace": ("v1", False),
    "ClusterRole": ("rbac_v1", False),
    "ClusterRoleBinding": ("rbac_v1", False),
}


def object_ref_from_manifest(manifest: dict[str, Any]) -> ObjectRef:
    """Build a typed reference from a Kubernetes manifest or API response."""
    metadata = _metadata(manifest)
    namespace = _optional_string(metadata, "namespace")
    kind = _required_string(manifest, "kind")
    namespaced = _RESOURCE_APIS[kind][1] if kind in _RESOURCE_APIS else namespace is not None
    return ObjectRef(
        api_version=_required_string(manifest, "apiVersion"),
        kind=kind,
        name=_required_string(metadata, "name"),
        namespace=namespace if namespaced else None,
        scope=ObjectScope.NAMESPACED if namespaced else ObjectScope.CLUSTER,
        uid=_optional_string(metadata, "uid"),
        resource_version=_optional_string(metadata, "resourceVersion"),
    )


class KubernetesWriteHandler:
    """Execute typed mutation writes through the explicit Kubernetes client transport."""

    def __init__(self, transport: Any) -> None:
        """Configure the handler with the client selected by the composition root."""
        self._transport = transport

    def get_object(self, object_ref: ObjectRef) -> dict[str, Any] | None:
        """Read one object as a JSON-shaped dictionary, returning None on absence."""
        kind, name = _operation_identity(object_ref)
        api, namespaced = self._access(kind)
        read = getattr(api, _method_name("read", kind, namespaced))
        kwargs = {"name": name}
        if namespaced:
            kwargs["namespace"] = self._object_namespace(object_ref)
        try:
            return _as_dict(read(**kwargs))
        except ApiException as error:
            if error.status == 404:
                return None
            raise

    def create_object(self, manifest: dict[str, Any], *, dry_run: bool = False) -> dict[str, Any]:
        """Create one manifest without treating conflict as success or adoption."""
        object_ref = object_ref_from_manifest(manifest)
        kind, _name = _operation_identity(object_ref)
        api, namespaced = self._access(kind)
        create = getattr(api, _method_name("create", kind, namespaced))
        kwargs: dict[str, Any] = {"body": manifest}
        if namespaced:
            kwargs["namespace"] = self._object_namespace(object_ref)
        if dry_run:
            kwargs["dry_run"] = "All"
        return _as_dict(create(**kwargs))

    def server_side_dry_run(self, manifest: dict[str, Any]) -> dict[str, Any]:
        """Execute a server-side dry-run create without persisting an object."""
        return self.create_object(manifest, dry_run=True)

    def create_owned_object(self, effect: EffectSpec) -> ObjectRef:
        """Create the declared object and complete its identity from the API response."""
        body = effect.body
        if not isinstance(body, dict):
            raise ValueError("create effect requires a manifest body")
        self._require_manifest_match(effect.target, body)
        created = self.create_object(body)
        metadata = _metadata(created)
        uid = _optional_string(metadata, "uid")
        resource_version = _optional_string(metadata, "resourceVersion")
        if uid is None or resource_version is None:
            raise ValueError("create response did not complete object identity")
        return effect.target.model_copy(update={"uid": uid, "resource_version": resource_version})

    def delete_owned_object(self, effect: EffectSpec) -> ObjectRef:
        """Delete the declared object with UID and resourceVersion preconditions."""
        current = self.get_object(effect.target)
        if current is None:
            raise ValueError("delete target is absent")
        metadata = _metadata(current)
        uid = _precondition_value(effect.target.uid, _optional_string(metadata, "uid"), "uid")
        resource_version = _precondition_value(
            effect.target.resource_version,
            _optional_string(metadata, "resourceVersion"),
            "resourceVersion",
        )
        preconditions = V1DeleteOptions(
            preconditions=V1Preconditions(uid=uid, resource_version=resource_version)
        )
        kind, name = _operation_identity(effect.target)
        api, namespaced = self._access(kind)
        delete = getattr(api, _method_name("delete", kind, namespaced))
        kwargs: dict[str, Any] = {"name": name, "body": preconditions}
        if namespaced:
            kwargs["namespace"] = self._object_namespace(effect.target)
        delete(**kwargs)
        return effect.target.model_copy(update={"uid": uid, "resource_version": resource_version})

    def patch_deployment(self, effect: EffectSpec) -> ObjectRef:
        """Apply the declared RFC 6902 patch to one Deployment."""
        api = self._transport.apps_v1
        self._patch(api.patch_namespaced_deployment, effect, namespaced=True)
        return effect.target

    def rollback_deployment(self, effect: EffectSpec) -> ObjectRef:
        """Rollback one Deployment through the transport's pinned rollback mechanism."""
        rollback = getattr(self._transport, "rollback_deployment", None)
        if not callable(rollback):
            raise ValueError("transport does not provide deployment rollback")
        if rollback(effect.target.name) is False:
            raise ValueError("deployment rollback failed")
        return effect.target

    def patch_namespace_labels(self, effect: EffectSpec) -> ObjectRef:
        """Apply the declared RFC 6902 patch to the authorized Namespace labels."""
        api = self._transport.v1
        self._patch(api.patch_namespace, effect, namespaced=False)
        return effect.target

    def _patch(self, method: Callable[..., Any], effect: EffectSpec, *, namespaced: bool) -> None:
        kwargs: dict[str, Any] = {"name": effect.target.name, "body": list(effect.patch or ())}
        if namespaced:
            kwargs["namespace"] = self._object_namespace(effect.target)
        if _accepts_keyword(method, "_content_type"):
            kwargs["_content_type"] = JSON_PATCH_CONTENT_TYPE
        method(**kwargs)

    def _access(self, kind: str) -> tuple[Any, bool]:
        entry = _RESOURCE_APIS.get(kind)
        if entry is None:
            raise ValueError(f"unsupported object kind: {kind}")
        return getattr(self._transport, entry[0]), entry[1]

    def _object_namespace(self, object_ref: ObjectRef) -> str:
        if object_ref.namespace:
            return object_ref.namespace
        namespace = getattr(self._transport, "namespace", None)
        if isinstance(namespace, str) and namespace:
            return namespace
        raise ValueError("namespaced object reference has no namespace")

    def _require_manifest_match(self, target: ObjectRef, manifest: dict[str, Any]) -> None:
        actual = object_ref_from_manifest(manifest)
        if (
            actual.api_version != target.api_version
            or actual.kind != target.kind
            or actual.name != target.name
            or actual.namespace != target.namespace
        ):
            raise ValueError("create target does not match manifest identity")


def patch_operations(patch: Any) -> tuple[dict[str, Any], ...]:
    """Return a validated RFC 6902 operation sequence."""
    if not isinstance(patch, (list, tuple)):
        raise MutationDeniedError("patch effect is not an RFC 6902 operation sequence")
    operations = []
    for operation in patch:
        if (
            not isinstance(operation, dict)
            or not isinstance(operation.get("op"), str)
            or not isinstance(operation.get("path"), str)
        ):
            raise MutationDeniedError("patch operation is malformed")
        operations.append(operation)
    return tuple(operations)


def parse_json_pointer(path: Any) -> list[str]:
    """Parse one RFC 6901 pointer into exact unescaped tokens."""
    if not isinstance(path, str) or not path.startswith("/"):
        raise MutationDeniedError("patch path is not a JSON Pointer")
    return [_unescape_pointer_token(token) for token in path[1:].split("/")]


def has_container_zero(live: dict[str, Any]) -> bool:
    """Whether a live Deployment pod template contains container zero."""
    spec = live.get("spec", {})
    template = spec.get("template", {}) if isinstance(spec, dict) else {}
    pod_spec = template.get("spec", {}) if isinstance(template, dict) else {}
    containers = pod_spec.get("containers", []) if isinstance(pod_spec, dict) else []
    return isinstance(containers, list) and bool(containers)


def _unescape_pointer_token(token: str) -> str:
    output: list[str] = []
    index = 0
    while index < len(token):
        if token[index] != "~":
            output.append(token[index])
            index += 1
            continue
        if index + 1 >= len(token) or token[index + 1] not in "01":
            raise MutationDeniedError("patch path contains an invalid JSON Pointer escape")
        output.append("~" if token[index + 1] == "0" else "/")
        index += 2
    return "".join(output)


def _operation_identity(object_ref: ObjectRef) -> tuple[str, str]:
    if object_ref.kind is None or object_ref.name is None:
        raise ValueError("operation target identity is incomplete")
    return object_ref.kind, object_ref.name


def _method_name(verb: str, kind: str, namespaced: bool) -> str:
    resource = re.sub(r"(?<!^)(?=[A-Z])", "_", kind).lower()
    scope = "namespaced_" if namespaced else ""
    return f"{verb}_{scope}{resource}"


def _precondition_value(declared: str | None, observed: str | None, field: str) -> str:
    if declared and observed and declared != observed:
        raise ValueError(f"delete target {field} does not match the live object")
    value = declared or observed
    if value is None:
        raise ValueError(f"delete target lacks precondition {field}")
    return value


def _metadata(obj: dict[str, Any]) -> dict[str, Any]:
    metadata = obj.get("metadata")
    return metadata if isinstance(metadata, dict) else {}


def _as_dict(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, dict):
        return value
    sanitized = client.ApiClient().sanitize_for_serialization(value)
    return sanitized if isinstance(sanitized, dict) else {}


def _required_string(obj: dict[str, Any], key: str) -> str:
    value = obj.get(key)
    if not isinstance(value, str) or not value:
        raise ValueError(f"object manifest missing {key}")
    return value


def _optional_string(obj: dict[str, Any], key: str) -> str | None:
    value = obj.get(key)
    return value if isinstance(value, str) and value else None


def _accepts_keyword(function: Callable[..., Any], keyword: str) -> bool:
    try:
        signature = inspect.signature(function)
    except (TypeError, ValueError):
        return True
    return keyword in signature.parameters or any(
        parameter.kind is inspect.Parameter.VAR_KEYWORD
        for parameter in signature.parameters.values()
    )
