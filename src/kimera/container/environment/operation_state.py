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

from .object_state import coerce_object_reference, reference_key

PENDING_OUTCOMES = frozenset({"intended", "pending", "in_progress", "applied", "failed", "unknown"})
TERMINAL_OUTCOMES = frozenset({"cleanup_verified", "cleanup-verified"})


def initial_pending_ids(
    operations: list[dict[str, Any]], active_operation_id: object
) -> tuple[str, ...]:
    """Collect unresolved journal and active-operation identifiers."""
    pending = {
        str(operation.get("operation_id"))
        for operation in operations
        if isinstance(operation, dict)
        and operation.get("operation_id")
        and operation_outcome(operation) in PENDING_OUTCOMES
    }
    if active_operation_id:
        pending.add(str(active_operation_id))
    return tuple(sorted(pending))


def operation_outcome(operation: dict[str, Any]) -> str:
    """Read either journal operation outcome spelling."""
    return outcome_value(operation.get("state", operation.get("outcome")))


def outcome_value(value: object) -> str:
    """Normalize enum-like and plain outcome values."""
    return str(getattr(value, "value", value or ""))


def operation_ref(operation: dict[str, Any]) -> object:
    """Read either journal operation reference spelling."""
    return operation.get("target", operation.get("object_ref", {}))


def operation_id_for_reference(
    operations: list[dict[str, Any]], key: tuple[str, str, str | None, str]
) -> str | None:
    """Find the journal operation identifier for an object key."""
    for operation in operations:
        if reference_key(coerce_object_reference(operation_ref(operation))) == key:
            operation_id = operation.get("operation_id")
            return str(operation_id) if operation_id else None
    return None
