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

from kimera.domain.object_ref import ObjectRef, ObjectScope

MANAGED_BY_LABEL = "app.kubernetes.io/managed-by"
RUN_ID_LABEL = "kimera.io/run-id"


def metadata(kubernetes_object: dict[str, Any]) -> dict[str, Any]:
    """Return object metadata as a mapping."""
    value = kubernetes_object.get("metadata")
    return value if isinstance(value, dict) else {}


def labels(kubernetes_object: dict[str, Any]) -> dict[str, Any]:
    """Return object labels as a mapping."""
    value = metadata(kubernetes_object).get("labels")
    return value if isinstance(value, dict) else {}


def optional_text(value: object) -> str | None:
    """Return a non-empty string or None."""
    return value if isinstance(value, str) and value else None


def coerce_scope(value: object) -> ObjectScope | None:
    """Coerce scope input without raising on legacy values."""
    if isinstance(value, ObjectScope):
        return value
    if isinstance(value, str):
        try:
            return ObjectScope(value)
        except ValueError:
            return None
    return None


def consistent_scope(scope: ObjectScope | None, namespace: str | None) -> ObjectScope | None:
    """Drop scope values inconsistent with namespace presence."""
    if scope is ObjectScope.NAMESPACED and namespace is None:
        return None
    if scope is ObjectScope.CLUSTER and namespace is not None:
        return None
    return scope


def coerce_object_reference(value: object) -> ObjectRef:
    """Coerce durable or in-memory reference-shaped data without inventing identity."""
    if isinstance(value, ObjectRef):
        return value
    if isinstance(value, dict):
        namespace = optional_text(value.get("namespace"))
        scope = consistent_scope(coerce_scope(value.get("scope")), namespace)
        return ObjectRef(
            api_version=optional_text(value.get("api_version")),
            kind=optional_text(value.get("kind")),
            name=optional_text(value.get("name")),
            namespace=namespace,
            scope=scope,
            uid=optional_text(value.get("uid")),
            resource_version=optional_text(value.get("resource_version")),
        )
    namespace = optional_text(getattr(value, "namespace", None))
    scope = consistent_scope(coerce_scope(getattr(value, "scope", None)), namespace)
    return ObjectRef(
        api_version=optional_text(getattr(value, "api_version", None)),
        kind=optional_text(getattr(value, "kind", None)),
        name=optional_text(getattr(value, "name", None)),
        namespace=namespace,
        scope=scope,
        uid=optional_text(getattr(value, "uid", None)),
        resource_version=optional_text(getattr(value, "resource_version", None)),
    )


def complete_identity(reference: ObjectRef) -> bool:
    """Return whether a reference identifies one object."""
    if not (reference.api_version and reference.kind and reference.name and reference.scope):
        return False
    if reference.scope is ObjectScope.NAMESPACED and reference.namespace is None:
        return False
    return reference.scope is not ObjectScope.CLUSTER or reference.namespace is None


def reference_dict(reference: ObjectRef) -> dict[str, Any]:
    """Serialize a reference for comparison inputs."""
    return reference.model_dump(mode="python")


def reference_key(reference: ObjectRef) -> tuple[str, str, str | None, str]:
    """Return the canonical object identity key."""
    return (
        reference.api_version or "",
        reference.kind or "",
        reference.namespace,
        reference.name or "",
    )


def live_object_key(kubernetes_object: dict[str, Any]) -> tuple[str, str, str | None, str]:
    """Return the canonical live-object identity key."""
    object_metadata = metadata(kubernetes_object)
    namespace = object_metadata.get("namespace")
    return (
        str(kubernetes_object.get("apiVersion", "")),
        str(kubernetes_object.get("kind", "")),
        namespace if isinstance(namespace, str) else None,
        str(object_metadata.get("name", "")),
    )


def reference_from_live(kubernetes_object: dict[str, Any]) -> ObjectRef:
    """Extract typed identity evidence from a live object."""
    object_metadata = metadata(kubernetes_object)
    kind = optional_text(kubernetes_object.get("kind"))
    namespace = optional_text(object_metadata.get("namespace"))
    if namespace is not None:
        scope = ObjectScope.NAMESPACED
    elif kind == "Namespace":
        scope = ObjectScope.CLUSTER
    else:
        scope = None
    return ObjectRef(
        api_version=optional_text(kubernetes_object.get("apiVersion")),
        kind=kind,
        name=optional_text(object_metadata.get("name")),
        namespace=namespace,
        scope=scope,
        uid=optional_text(object_metadata.get("uid")),
        resource_version=optional_text(object_metadata.get("resourceVersion")),
    )


def has_run_labels(kubernetes_object: dict[str, Any], run_id: str) -> bool:
    """Return whether Kimera run ownership labels match."""
    object_labels = labels(kubernetes_object)
    return (
        object_labels.get(MANAGED_BY_LABEL) == "kimera"
        and object_labels.get(RUN_ID_LABEL) == run_id
    )


def is_lock_object(kubernetes_object: dict[str, Any], lock_name: str) -> bool:
    """Return whether an object is the active run lock."""
    return (
        kubernetes_object.get("kind") == "ConfigMap"
        and metadata(kubernetes_object).get("name") == lock_name
    )


def deduplicate_references(references: list[ObjectRef]) -> tuple[ObjectRef, ...]:
    """Deduplicate references while preserving first-seen order."""
    unique: dict[tuple[str | None, str | None, str | None, str | None, str | None], ObjectRef] = {}
    for reference in references:
        unique.setdefault(
            (
                reference.api_version,
                reference.kind,
                reference.namespace,
                reference.name,
                reference.uid,
            ),
            reference,
        )
    return tuple(unique.values())
