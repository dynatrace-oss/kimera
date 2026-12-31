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
import json
from pathlib import Path
from typing import Any

from kimera.domain.mutation import MutationFamily

from .baseline_capture import Baseline, BaselineSnapshot
from .object_state import coerce_object_reference
from .operation_state import TERMINAL_OUTCOMES, operation_outcome
from .state_store import StateStore, check_run_consistency


def read_consistent_documents(
    lock_store: Any,
    state_root: Path,
    lock: Any,
    *,
    evaluate_approval_state: bool = True,
) -> dict[str, dict[str, Any]]:
    """Read the three consistent durable run documents."""
    consistency = check_run_consistency(
        state_root,
        cluster_uid=str(lock_store.cluster_uid),
        namespace_uid=str(lock_store.namespace_uid),
        run_id=lock.run_id,
        profile_digest=lock.profile_digest,
        approval_digest=lock.approval_digest if evaluate_approval_state else None,
        evaluate_approval_state=evaluate_approval_state,
    )
    if not consistency.consistent:
        raise ValueError("local guarded-run state is inconsistent")
    store = StateStore(state_root)
    environment_dir = store.environment_dir(
        str(lock_store.cluster_uid), str(lock_store.namespace_uid)
    )
    documents: dict[str, dict[str, Any]] = {}
    for file_name in ("run.json", "journal.json", "baseline.json"):
        document = json.loads(store.read_bytes(environment_dir / file_name).decode("utf-8"))
        if not isinstance(document, dict):
            raise ValueError(f"local state document is invalid: {file_name}")
        documents[file_name] = document
    return documents


def read_approval_scope(
    lock_store: Any, state_root: Path, lock: Any
) -> tuple[frozenset[str], int] | None:
    """Read the durable approval scope for an approval-bound run."""
    if lock.approval_digest is None:
        return None
    documents = read_consistent_documents(lock_store, state_root, lock)
    scope = documents["run.json"].get("approval_scope")
    if not isinstance(scope, dict):
        raise ValueError("approval scope is missing from durable run state")
    families = scope.get("families")
    max_operations = scope.get("max_operations")
    vocabulary = {family.value for family in MutationFamily}
    if (
        not isinstance(families, list)
        or any(not isinstance(family, str) or family not in vocabulary for family in families)
        or type(max_operations) is not int
        or max_operations <= 0
    ):
        raise ValueError("approval scope in durable run state is malformed")
    return frozenset(families), max_operations


def baseline_from_document(document: dict[str, Any], namespace: str) -> Baseline:
    """Convert durable baseline JSON into typed snapshots."""
    snapshots: list[BaselineSnapshot] = []
    objects = document.get("objects")
    if isinstance(objects, list):
        for entry in objects:
            if not isinstance(entry, dict):
                raise ValueError("baseline object entry is malformed")
            object_ref = entry.get("object_ref")
            desired_state = entry.get("desired_state")
            if not isinstance(object_ref, dict) or not isinstance(desired_state, dict):
                raise ValueError("baseline object entry is missing typed state")
            snapshots.append(
                BaselineSnapshot(
                    object_ref=coerce_object_reference(object_ref),
                    desired_state=copy.deepcopy(desired_state),
                )
            )
    return Baseline(
        namespace=namespace,
        captured_at=str(document.get("captured_at", "")),
        snapshots=tuple(snapshots),
    )


def mark_operations_cleanup_verified(
    lock_store: Any, state_root: Path, journal: dict[str, Any]
) -> None:
    """Mark non-terminal journaled operations cleanup-verified."""
    store = StateStore(state_root)
    environment_dir = store.environment_dir(
        str(lock_store.cluster_uid), str(lock_store.namespace_uid)
    )
    updated = copy.deepcopy(journal)
    operations = updated.get("operations")
    if isinstance(operations, list):
        for operation in operations:
            if (
                isinstance(operation, dict)
                and operation_outcome(operation) not in TERMINAL_OUTCOMES
            ):
                key = "outcome" if "outcome" in operation else "state"
                operation[key] = "cleanup_verified"
    payload = json.dumps(updated, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    store.write_bytes(environment_dir / "journal.json", payload)


def transition_closed_and_delete(lock_store: Any) -> None:
    """Record the closed phase before deleting the run lock."""
    current = lock_store.read()
    if current is None:
        raise ValueError("run lock is already absent")
    if current.phase != "closed":
        lock_store.compare_and_swap(current.resource_version, phase="closed")
    lock_store.delete()
