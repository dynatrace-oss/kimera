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

import re
from typing import NamedTuple, TypeGuard

_OPERATION = "assess_namespace"
_NAMESPACE = re.compile(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?")
_OPERATIONS = 1
_MUTATIONS = 0


class Decision(NamedTuple):
    """Local admission result, independent of Kubernetes authorization."""

    allowed: bool
    reason: str


def assessment_request(namespace: str) -> dict[str, object]:
    """Request one whole read-only assessment."""
    return {
        "operation": _OPERATION,
        "namespace": namespace,
        "budget": {"operations": _OPERATIONS, "mutations": _MUTATIONS},
    }


def _has_fields(raw: object, *fields: str) -> TypeGuard[dict[str, object]]:
    return (
        type(raw) is dict
        and len(raw) == len(fields)
        and all(type(key) is str and key in fields for key in raw)
    )


def decide(raw: object) -> Decision:
    """Admit only the closed namespace assessment request."""
    if not _has_fields(raw, "operation", "namespace", "budget"):
        return Decision(False, "Invalid assessment request fields")
    operation = raw["operation"]
    if type(operation) is not str or operation != _OPERATION:
        return Decision(False, "Unsupported assessment operation")
    namespace = raw["namespace"]
    if type(namespace) is not str or not _NAMESPACE.fullmatch(namespace):
        return Decision(False, "Invalid assessment namespace")
    budget = raw["budget"]
    if not _has_fields(budget, "operations", "mutations"):
        return Decision(False, "Invalid assessment budget fields")
    operations, mutations = budget["operations"], budget["mutations"]
    if type(operations) is not int or operations != _OPERATIONS:
        return Decision(False, "Assessment requires one operation")
    if type(mutations) is not int or mutations != _MUTATIONS:
        return Decision(False, "Assessment requires zero mutations")
    return Decision(True, "Read-only namespace assessment allowed")
