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
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from kimera.domain.baseline import ObjectSnapshot
from kimera.domain.object_ref import ObjectRef, ObjectScope

from .utc_format import format_utc_instant

ObjectReference = ObjectRef
BaselineSnapshot = ObjectSnapshot

_INVENTORY_KEYS = (
    "deployments",
    "network_policies",
    "service_accounts",
    "roles",
    "role_bindings",
)
_EXPECTED_KINDS = {
    "deployments": "Deployment",
    "network_policies": "NetworkPolicy",
    "service_accounts": "ServiceAccount",
    "roles": "Role",
    "role_bindings": "RoleBinding",
}
_NAMESPACE_LABELS = (
    "pod-security.kubernetes.io/enforce",
    "pod-security.kubernetes.io/audit",
    "pod-security.kubernetes.io/warn",
)
_POD_SPEC_FIELDS = ("hostPID", "hostNetwork", "serviceAccountName", "automountServiceAccountToken")


class Baseline(BaseModel):
    """Semantic baseline for the approved mutation blast radius."""

    model_config = ConfigDict(frozen=True)

    schema_version: int = 1
    namespace: str
    captured_at: str
    snapshots: tuple[BaselineSnapshot, ...] = ()


class CaptureResult(BaseModel):
    """Baseline capture outcome. Mutation is authorized only after a complete capture."""

    model_config = ConfigDict(frozen=True)

    complete: bool
    mutation_authorized: bool
    failure: str | None = None
    baseline: Baseline | None = None


def capture_baseline(
    inventory_reader: Callable[[], dict[str, Any]],
    *,
    namespace: str,
    convergence_deadline_seconds: int,
    monotonic: Callable[[], float],
) -> CaptureResult:
    """Capture typed desired state without retaining secret-capable content."""
    started = monotonic()
    try:
        if convergence_deadline_seconds <= 0:
            raise ValueError("capture deadline must be positive")
        inventory = inventory_reader()
        snapshots = _snapshots_from_inventory(inventory, namespace)
    except (AttributeError, KeyError, TypeError, ValueError) as e:
        return CaptureResult(
            complete=False,
            mutation_authorized=False,
            failure=f"baseline capture incomplete: {e}",
        )

    elapsed = monotonic() - started
    if elapsed > convergence_deadline_seconds:
        return CaptureResult(
            complete=False,
            mutation_authorized=False,
            failure="baseline capture incomplete: convergence deadline exceeded",
        )
    baseline = Baseline(
        namespace=namespace,
        captured_at=format_utc_instant(datetime.now(tz=UTC)),
        snapshots=tuple(snapshots),
    )
    return CaptureResult(complete=True, mutation_authorized=True, baseline=baseline)


def extract_desired_state(kubernetes_object: dict[str, Any]) -> dict[str, Any]:
    """Project one live object onto its kind's approved desired-state field set."""
    kind = kubernetes_object.get("kind")
    if kind == "Namespace":
        labels = _mapping(_mapping(kubernetes_object.get("metadata")).get("labels"))
        selected = {key: copy.deepcopy(labels[key]) for key in _NAMESPACE_LABELS if key in labels}
        return {"metadata": {"labels": selected}}
    if kind == "Deployment":
        pod_spec = _mapping(
            _mapping(_mapping(kubernetes_object.get("spec")).get("template")).get("spec")
        )
        state_spec = {
            field: copy.deepcopy(pod_spec[field]) for field in _POD_SPEC_FIELDS if field in pod_spec
        }
        containers = pod_spec.get("containers")
        if (
            not isinstance(containers, list)
            or not containers
            or not isinstance(containers[0], dict)
        ):
            raise ValueError("deployment container zero is missing")
        container = containers[0]
        container_state: dict[str, Any] = {}
        for field in ("securityContext", "resources"):
            if field in container:
                container_state[field] = copy.deepcopy(container[field])
        state_spec["containers"] = [container_state]
        return {"spec": {"template": {"spec": state_spec}}}
    if kind == "NetworkPolicy":
        return {"spec": copy.deepcopy(_mapping(kubernetes_object.get("spec")))}
    if kind == "Role":
        return {"rules": copy.deepcopy(_list(kubernetes_object.get("rules")))}
    if kind == "RoleBinding":
        return {
            "subjects": copy.deepcopy(_list(kubernetes_object.get("subjects"))),
            "roleRef": copy.deepcopy(_mapping(kubernetes_object.get("roleRef"))),
        }
    if kind == "ServiceAccount":
        state: dict[str, Any] = {}
        if "automountServiceAccountToken" in kubernetes_object:
            state["automountServiceAccountToken"] = copy.deepcopy(
                kubernetes_object["automountServiceAccountToken"]
            )
        return state
    raise ValueError(f"unsupported baseline object kind: {kind}")


def object_reference(kubernetes_object: dict[str, Any]) -> ObjectReference:
    """Extract identity evidence while excluding resourceVersion from desired state."""
    metadata = _mapping(kubernetes_object.get("metadata"))
    kind = _required_string(kubernetes_object, "kind")
    scope = ObjectScope.CLUSTER if kind == "Namespace" else ObjectScope.NAMESPACED
    namespace = None if scope is ObjectScope.CLUSTER else _required_string(metadata, "namespace")
    return ObjectReference(
        api_version=_required_string(kubernetes_object, "apiVersion"),
        kind=kind,
        name=_required_string(metadata, "name"),
        namespace=namespace,
        scope=scope,
        uid=_required_string(metadata, "uid"),
        resource_version=_required_string(metadata, "resourceVersion"),
    )


def snapshot_for_object(kubernetes_object: dict[str, Any]) -> BaselineSnapshot:
    """Capture one typed object snapshot."""
    return BaselineSnapshot(
        object_ref=object_reference(kubernetes_object),
        desired_state=extract_desired_state(kubernetes_object),
    )


def _snapshots_from_inventory(inventory: dict[str, Any], namespace: str) -> list[BaselineSnapshot]:
    if not isinstance(inventory, dict):
        raise ValueError("inventory is not an object")
    namespace_object = inventory.get("namespace")
    if not isinstance(namespace_object, dict):
        raise ValueError("namespace inventory is missing")
    if namespace_object.get("kind") != "Namespace":
        raise ValueError("namespace inventory has the wrong kind")
    namespace_metadata = _mapping(namespace_object.get("metadata"))
    if namespace_metadata.get("name") != namespace:
        raise ValueError("namespace inventory does not match the authorized namespace")

    snapshots = [snapshot_for_object(namespace_object)]
    for key in _INVENTORY_KEYS:
        objects = inventory.get(key)
        if not isinstance(objects, list):
            raise ValueError(f"inventory collection is missing or invalid: {key}")
        expected_kind = _EXPECTED_KINDS[key]
        for kubernetes_object in objects:
            if not isinstance(kubernetes_object, dict):
                raise ValueError(f"inventory object is invalid: {key}")
            if kubernetes_object.get("kind") != expected_kind:
                raise ValueError(f"inventory object kind mismatch: {key}")
            metadata = _mapping(kubernetes_object.get("metadata"))
            if metadata.get("namespace") != namespace:
                raise ValueError(f"inventory object escapes the authorized namespace: {key}")
            snapshots.append(snapshot_for_object(kubernetes_object))
    return snapshots


def _mapping(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _required_string(mapping: dict[str, Any], key: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value:
        raise ValueError(f"object identity field is missing: {key}")
    return value
