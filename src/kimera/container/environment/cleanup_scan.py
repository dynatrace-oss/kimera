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

from .baseline_capture import Baseline, ObjectReference
from .object_state import (
    coerce_object_reference,
    has_run_labels,
    is_lock_object,
    live_object_key,
    metadata,
    reference_from_live,
    reference_key,
)

_BASELINE_KINDS = frozenset(
    {"Namespace", "Deployment", "NetworkPolicy", "ServiceAccount", "Role", "RoleBinding"}
)


def run_owned_objects(
    live_objects: list[dict[str, Any]], *, run_id: str, lock_name: str
) -> list[dict[str, Any]]:
    """Return live run-owned objects excluding the active lock."""
    return [
        kubernetes_object
        for kubernetes_object in live_objects
        if has_run_labels(kubernetes_object, run_id)
        and not is_lock_object(kubernetes_object, lock_name)
    ]


def baseline_identity_failures(
    baseline: Baseline, live_objects: list[dict[str, Any]]
) -> list[ObjectReference]:
    """Return baseline objects missing or carrying replacement UIDs."""
    live_index = {
        live_object_key(kubernetes_object): kubernetes_object for kubernetes_object in live_objects
    }
    failures: list[ObjectReference] = []
    for snapshot in baseline.snapshots:
        live = live_index.get(reference_key(snapshot.object_ref))
        if live is None:
            failures.append(snapshot.object_ref)
            continue
        if metadata(live).get("uid") != snapshot.object_ref.uid:
            failures.append(reference_from_live(live))
    return failures


def new_unowned_baseline_objects(
    baseline: Baseline,
    live_objects: list[dict[str, Any]],
    *,
    run_id: str,
    lock_name: str,
) -> list[ObjectReference]:
    """Return external baseline-kind objects absent from the baseline."""
    baseline_keys = {reference_key(snapshot.object_ref) for snapshot in baseline.snapshots}
    external: list[ObjectReference] = []
    for kubernetes_object in live_objects:
        if kubernetes_object.get("kind") not in _BASELINE_KINDS:
            continue
        if is_lock_object(kubernetes_object, lock_name):
            continue
        if has_run_labels(kubernetes_object, run_id):
            continue
        if live_object_key(kubernetes_object) not in baseline_keys:
            external.append(reference_from_live(kubernetes_object))
    return external


def converged(status: dict[str, Any]) -> bool:
    """Evaluate one controller convergence status."""
    if status.get("timed_out") is True:
        return False
    observed = _integer(status.get("observed_generation"))
    post_write = _integer(status.get("post_write_generation"))
    required = _integer(status.get("required_replicas"))
    if observed is None or post_write is None or required is None or observed < post_write:
        return False
    for field in ("updated_replicas", "ready_replicas", "available_replicas"):
        value = _integer(status.get(field))
        if value is None or value < required:
            return False
    return True


def journaled_replacements(
    journaled_objects: list[dict[str, Any]],
    live_objects: list[dict[str, Any]],
    *,
    run_id: str,
) -> list[ObjectReference]:
    """Return live objects whose journaled identity evidence was replaced."""
    replacements: list[ObjectReference] = []
    live_index = {
        live_object_key(kubernetes_object): kubernetes_object for kubernetes_object in live_objects
    }
    for reference in journaled_objects:
        wanted = reference_key(coerce_object_reference(reference))
        kubernetes_object = live_index.get(wanted)
        if kubernetes_object is None:
            continue
        live_uid = metadata(kubernetes_object).get("uid")
        journaled_uid = reference.get("uid")
        if journaled_uid is not None:
            replaced = live_uid != journaled_uid
        else:
            replaced = not has_run_labels(kubernetes_object, run_id)
        if replaced:
            replacements.append(reference_from_live(kubernetes_object))
    return replacements


def lock_absent(lock: Any) -> bool:
    """Confirm lock absence through the strongest available port."""
    read = getattr(lock, "read", None)
    if callable(read):
        try:
            return read() is None
        except Exception:
            return False
    return bool(getattr(lock, "deleted", False))


def _integer(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None
