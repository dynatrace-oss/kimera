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
from typing import Any, TypedDict

from .baseline_capture import (
    _NAMESPACE_LABELS,
    _POD_SPEC_FIELDS,
    Baseline,
    ObjectReference,
    extract_desired_state,
)
from .object_state import (
    coerce_object_reference,
    has_run_labels,
    is_lock_object,
    live_object_key,
    metadata,
    reference_from_live,
    reference_key,
)
from .operation_state import (
    TERMINAL_OUTCOMES,
    operation_id_for_reference,
    operation_outcome,
    operation_ref,
)


class OperationReconciliation(TypedDict):
    """Internal result of observation-based operation reconciliation."""

    writes: int
    unresolved: tuple[str, ...]
    residual_objects: list[ObjectReference]


def reconcile_operations(
    *,
    cluster: Any,
    operations: list[dict[str, Any]],
    initial_live_objects: list[dict[str, Any]],
    baseline: Baseline,
    run_id: str,
    lock_name: str,
) -> OperationReconciliation:
    """Reverse journal effects by observation in reverse operation order."""
    writes = 0
    unresolved: list[str] = []
    residual: list[ObjectReference] = []
    delete_attempted: set[tuple[str, str, str | None, str]] = set()
    baseline_snapshots = {
        reference_key(snapshot.object_ref): snapshot for snapshot in baseline.snapshots
    }
    journal_uids = {
        reference_key(coerce_object_reference(operation_ref(operation))): coerce_object_reference(
            operation_ref(operation)
        ).uid
        for operation in operations
    }

    def delete_owned(reference: ObjectReference) -> bool:
        nonlocal writes
        key = reference_key(reference)
        delete_attempted.add(key)
        try:
            removed = cluster.delete_object(
                reference.api_version,
                reference.kind,
                reference.namespace,
                reference.name,
                expected_uid=reference.uid,
            )
        except Exception:
            return False
        if removed is not False:
            writes += 1
        return True

    for operation in reversed(operations):
        if operation_outcome(operation) in TERMINAL_OUTCOMES:
            continue
        operation_id = str(operation.get("operation_id", ""))
        reference = coerce_object_reference(operation_ref(operation))
        key = reference_key(reference)
        try:
            live = cluster.get_object(
                reference.api_version, reference.kind, reference.namespace, reference.name
            )
        except Exception:
            unresolved.append(operation_id)
            continue
        if live is None:
            continue
        live_reference = reference_from_live(live)
        if has_run_labels(live, run_id):
            residual.append(live_reference)
            if reference.uid is not None and metadata(live).get("uid") != reference.uid:
                unresolved.append(operation_id)
                continue
            if key not in delete_attempted and not delete_owned(reference):
                unresolved.append(operation_id)
            continue

        snapshot = baseline_snapshots.get(key)
        if snapshot is None:
            unresolved.append(operation_id)
            continue
        baseline_uid = snapshot.object_ref.uid
        if baseline_uid is not None and metadata(live).get("uid") != baseline_uid:
            unresolved.append(operation_id)
            continue
        try:
            changed = extract_desired_state(live) != snapshot.desired_state
        except ValueError:
            changed = True
        if not changed:
            continue
        try:
            restore_typed_state(cluster, reference, live, snapshot.desired_state)
            writes += 1
        except ValueError:
            unresolved.append(operation_id)

    for kubernetes_object in initial_live_objects:
        if is_lock_object(kubernetes_object, lock_name) or not has_run_labels(
            kubernetes_object, run_id
        ):
            continue
        live_reference = reference_from_live(kubernetes_object)
        key = reference_key(live_reference)
        if key in delete_attempted:
            continue
        expected_uid = journal_uids.get(key)
        if expected_uid is not None and live_reference.uid != expected_uid:
            continue
        if live_reference not in residual:
            residual.append(live_reference)
        if not delete_owned(live_reference):
            scan_operation_id = operation_id_for_reference(operations, key)
            if scan_operation_id:
                unresolved.append(scan_operation_id)
    return {
        "writes": writes,
        "unresolved": tuple(sorted(set(unresolved))),
        "residual_objects": residual,
    }


def deployment_convergence(
    baseline: Baseline, live_objects: list[dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """Project live Deployment state into convergence evidence."""
    live_index = {live_object_key(item): item for item in live_objects}
    statuses: dict[str, dict[str, Any]] = {}
    for snapshot in baseline.snapshots:
        if snapshot.object_ref.kind != "Deployment":
            continue
        key = reference_key(snapshot.object_ref)
        live = live_index.get(key)
        if live is None:
            statuses[str(key)] = {}
            continue
        object_metadata = metadata(live)
        spec_value = live.get("spec")
        status_value = live.get("status")
        spec = spec_value if isinstance(spec_value, dict) else {}
        status = status_value if isinstance(status_value, dict) else {}
        statuses[str(key)] = {
            "observed_generation": status.get("observedGeneration"),
            "post_write_generation": object_metadata.get("generation"),
            "required_replicas": spec.get("replicas", 1),
            "updated_replicas": status.get("updatedReplicas"),
            "ready_replicas": status.get("readyReplicas"),
            "available_replicas": status.get("availableReplicas"),
        }
    return statuses


def restore_typed_state(
    cluster: Any,
    reference: ObjectReference,
    live: dict[str, Any],
    desired_state: dict[str, Any],
) -> None:
    """Restore one typed desired state through the cluster port."""
    restore = getattr(cluster, "restore_typed_state", None)
    if callable(restore):
        restore(reference, copy.deepcopy(desired_state))
        return
    replace = getattr(cluster, "replace_object", None)
    if callable(replace):
        replace(typed_state_replacement(live, desired_state))
        return
    raise ValueError("cluster port cannot restore typed desired state")


def typed_state_replacement(live: dict[str, Any], desired_state: dict[str, Any]) -> dict[str, Any]:
    """Build a full replacement whose controlled fields exactly match desired state."""
    kind = live.get("kind")
    if kind == "Deployment":
        return _deployment_replacement(live, desired_state)
    replacement = copy.deepcopy(live)
    if kind == "Namespace":
        labels = _required_mapping(desired_state, ("metadata", "labels"))
        object_metadata = replacement.get("metadata")
        if not isinstance(object_metadata, dict):
            raise ValueError("namespace metadata is missing")
        object_labels = object_metadata.setdefault("labels", {})
        if not isinstance(object_labels, dict):
            raise ValueError("namespace labels are malformed")
        for label in _NAMESPACE_LABELS:
            if label in labels:
                object_labels[label] = copy.deepcopy(labels[label])
            else:
                object_labels.pop(label, None)
        return replacement
    if kind == "NetworkPolicy":
        replacement["spec"] = copy.deepcopy(_required_value(desired_state, "spec"))
        return replacement
    if kind == "Role":
        replacement["rules"] = copy.deepcopy(_required_value(desired_state, "rules"))
        return replacement
    if kind == "RoleBinding":
        replacement["subjects"] = copy.deepcopy(_required_value(desired_state, "subjects"))
        replacement["roleRef"] = copy.deepcopy(_required_value(desired_state, "roleRef"))
        return replacement
    if kind == "ServiceAccount":
        if "automountServiceAccountToken" in desired_state:
            replacement["automountServiceAccountToken"] = copy.deepcopy(
                desired_state["automountServiceAccountToken"]
            )
        else:
            replacement.pop("automountServiceAccountToken", None)
        return replacement
    raise ValueError(f"unsupported restore object kind: {kind}")


def _deployment_replacement(live: dict[str, Any], desired_state: dict[str, Any]) -> dict[str, Any]:
    replacement = copy.deepcopy(live)
    desired_pod_spec = _required_mapping(desired_state, ("spec", "template", "spec"))
    pod_spec = _required_mapping(replacement, ("spec", "template", "spec"))
    for field in _POD_SPEC_FIELDS:
        if field in desired_pod_spec:
            pod_spec[field] = copy.deepcopy(desired_pod_spec[field])
        else:
            pod_spec.pop(field, None)

    desired_containers = desired_pod_spec.get("containers")
    if desired_containers is None:
        return replacement
    if (
        not isinstance(desired_containers, list)
        or len(desired_containers) != 1
        or not isinstance(desired_containers[0], dict)
    ):
        raise ValueError("deployment desired container zero is missing")
    containers = pod_spec.get("containers")
    if not isinstance(containers, list) or not containers or not isinstance(containers[0], dict):
        raise ValueError("live deployment container zero is missing")
    container = containers[0]
    desired_container = desired_containers[0]
    for field in ("securityContext", "resources"):
        if field in desired_container:
            container[field] = copy.deepcopy(desired_container[field])
        else:
            container.pop(field, None)
    return replacement


def _required_mapping(mapping: dict[str, Any], path: tuple[str, ...]) -> dict[str, Any]:
    value: Any = mapping
    for key in path:
        if not isinstance(value, dict):
            raise ValueError("typed desired-state path is missing")
        value = value.get(key)
    if not isinstance(value, dict):
        raise ValueError("typed desired-state path is missing")
    return value


def _required_value(mapping: dict[str, Any], key: str) -> Any:
    if key not in mapping:
        raise ValueError(f"typed desired-state field is missing: {key}")
    return mapping[key]
