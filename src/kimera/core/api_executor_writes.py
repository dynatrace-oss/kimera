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

"""Write-dispatch helpers for API-mode techniques."""

from typing import Any

from kimera.domain.mutation import (
    MUTATE_NAMESPACE,
    EffectAction,
    EffectSpec,
    MutationDeniedError,
    MutationWriteError,
    MutationWriter,
)
from kimera.domain.object_ref import ObjectRef, ObjectScope

from ..container.core.k8s_client import K8sClient
from .findings import TechniqueResult

_PSA_LABEL_PREFIX = "pod-security.kubernetes.io/"
_APPROVED_NAMESPACE_LABELS = frozenset(
    {_PSA_LABEL_PREFIX + name for name in ("enforce", "audit", "warn")}
)


def _handle_delete(
    k8s: K8sClient,
    resource_type: str,
    result: TechniqueResult,
    mutation_writer: MutationWriter | None = None,
) -> None:
    delete_dispatch: dict[str, Any] = {
        "events": lambda: k8s.v1.delete_collection_namespaced_event(k8s.namespace),
    }
    handler = delete_dispatch.get(resource_type)
    if handler is None:
        result.not_attempted.append(f"delete {resource_type} is not implemented")
        return
    if mutation_writer is not None:
        _deny_event_collection_delete(k8s, result, mutation_writer)
        return
    handler()
    result.success = True
    result.evidence.append(f"{resource_type} deleted from {k8s.namespace}")


def _deny_event_collection_delete(
    k8s: K8sClient,
    result: TechniqueResult,
    mutation_writer: MutationWriter,
) -> None:
    """Represent a reached event-collection delete so the guarded writer denies it."""
    target = ObjectRef(
        api_version="v1",
        kind="Event",
        name="events",
        namespace=k8s.namespace,
        scope=ObjectScope.NAMESPACED,
    )
    effect = EffectSpec(action=EffectAction.DELETE_COLLECTION, target=target)
    try:
        operation = mutation_writer.begin_operation(MUTATE_NAMESPACE, [effect])
    except MutationWriteError as error:
        result.not_attempted.append(f"delete events denied by mutation guard: {error}")
        return
    operation.abort("delete_collection has no executable slot")
    result.not_attempted.append("delete events has no executable guarded write")


def _handle_patch(
    k8s: K8sClient,
    resource_type: str,
    api_call: dict[str, Any],
    result: TechniqueResult,
    mutation_writer: MutationWriter | None = None,
) -> None:
    patch_body = api_call.get("patch", {}).get("body", {})
    if not patch_body:
        result.not_attempted.append("patch declared no body")
        return

    if resource_type == "namespaces":
        if mutation_writer is None:
            k8s.v1.patch_namespace(k8s.namespace, patch_body)
            result.success = True
            result.evidence.append(f"Namespace {k8s.namespace} patched")
            return
        _execute_guarded_namespace_patch(k8s, patch_body, result, mutation_writer)
    elif resource_type == "pods":
        result.not_attempted.append("patch pods requires a target_pod parameter")
    else:
        result.not_attempted.append(f"patch {resource_type} is not implemented")


def _execute_guarded_namespace_patch(
    k8s: K8sClient,
    patch_body: Any,
    result: TechniqueResult,
    mutation_writer: MutationWriter,
) -> None:
    patch = _namespace_label_patch_operations(patch_body)
    if patch is None:
        result.not_attempted.append("patch namespaces body is outside approved PSA label shape")
        return

    target = ObjectRef(
        api_version="v1",
        kind="Namespace",
        name=k8s.namespace,
        namespace=None,
        scope=ObjectScope.CLUSTER,
    )
    effect = EffectSpec(
        action=EffectAction.PATCH_NAMESPACE_LABELS,
        target=target,
        patch=patch,
    )
    try:
        operation = mutation_writer.begin_operation(MUTATE_NAMESPACE, [effect])
        try:
            operation.patch_namespace_labels(effect)
        except Exception:
            operation.abort("namespace-patch-failed")
            raise
        operation.complete()
    except MutationDeniedError as error:
        result.not_attempted.append(f"patch namespaces denied by mutation guard: {error}")
        return
    except MutationWriteError as error:
        result.evidence.append(f"Namespace patch failed: {error}")
        return

    result.success = True
    result.evidence.append(f"Namespace {k8s.namespace} patched")


def _namespace_label_patch_operations(patch_body: Any) -> tuple[dict[str, Any], ...] | None:
    """Translate the merge-label body into its equivalent approved RFC 6902 operations."""
    if not isinstance(patch_body, dict) or set(patch_body) != {"metadata"}:
        return None
    metadata = patch_body["metadata"]
    if not isinstance(metadata, dict) or set(metadata) != {"labels"}:
        return None
    labels = metadata["labels"]
    if not isinstance(labels, dict) or not labels:
        return None

    operations = []
    for label, value in labels.items():
        if label not in _APPROVED_NAMESPACE_LABELS or not isinstance(value, str):
            return None
        escaped = label.replace("~", "~0").replace("/", "~1")
        operations.append(
            {
                "op": "add",
                "path": f"/metadata/labels/{escaped}",
                "value": value,
            }
        )
    return tuple(operations)


def _handle_create(
    k8s: K8sClient,
    resource_type: str,
    api_call: dict[str, Any],
    result: TechniqueResult,
) -> None:
    """Fail closed for declared creates with no typed implementation."""
    del k8s, api_call
    result.not_attempted.append(f"create {resource_type} is not implemented")
