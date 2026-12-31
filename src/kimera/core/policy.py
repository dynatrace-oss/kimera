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

ASSESS_OPERATION = "assess_namespace"
MUTATE_DEPLOYMENT = "mutate_deployment"
MUTATE_NETWORK_POLICY = "mutate_network_policy"
MUTATE_RBAC = "mutate_rbac"
MUTATE_NAMESPACE = "mutate_namespace"
RUN_PROBE_POD = "run_probe_pod"

_MUTATION_OPERATIONS = frozenset(
    {
        MUTATE_DEPLOYMENT,
        MUTATE_NETWORK_POLICY,
        MUTATE_RBAC,
        MUTATE_NAMESPACE,
        RUN_PROBE_POD,
    }
)
_NAMESPACE = re.compile(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?")
_OPERATIONS = 1


class Decision(NamedTuple):
    """Local admission result, independent of Kubernetes authorization."""

    allowed: bool
    reason: str


def assessment_request(namespace: str) -> dict[str, object]:
    """Request one whole read-only assessment."""
    return {
        "operation": ASSESS_OPERATION,
        "namespace": namespace,
        "budget": {"operations": _OPERATIONS, "mutations": 0},
    }


def mutation_request(operation: str, namespace: str, mutations: int) -> dict[str, object]:
    """Request a bounded mutation of the named effect family."""
    return {
        "operation": operation,
        "namespace": namespace,
        "budget": {"operations": _OPERATIONS, "mutations": mutations},
    }


def mutation_decision(operation: str, namespace: str, mutations: int) -> Decision:
    """Decide a mutation request in one call."""
    return decide(mutation_request(operation, namespace, mutations))


def _has_fields(raw: object, *fields: str) -> TypeGuard[dict[str, object]]:
    return (
        type(raw) is dict
        and len(raw) == len(fields)
        and all(type(key) is str and key in fields for key in raw)
    )


def decide(raw: object) -> Decision:
    """Admit only closed assessment and mutation requests."""
    if not _has_fields(raw, "operation", "namespace", "budget"):
        return Decision(False, "Invalid request fields")
    operation = raw["operation"]
    if type(operation) is not str:
        return Decision(False, "Unsupported operation")
    namespace = raw["namespace"]
    if type(namespace) is not str or not _NAMESPACE.fullmatch(namespace):
        return Decision(False, "Invalid namespace")
    budget = raw["budget"]
    if not _has_fields(budget, "operations", "mutations"):
        return Decision(False, "Invalid budget fields")
    operations, mutations = budget["operations"], budget["mutations"]
    if type(operations) is not int or operations != _OPERATIONS:
        return Decision(False, "Request requires one operation")
    if operation == ASSESS_OPERATION:
        if type(mutations) is not int or mutations != 0:
            return Decision(False, "Assessment requires zero mutations")
        return Decision(True, "Read-only namespace assessment allowed")
    if operation in _MUTATION_OPERATIONS:
        if type(mutations) is not int or mutations < 1:
            return Decision(False, "Mutation requires a positive budget")
        return Decision(True, "Mutation allowed")
    return Decision(False, "Unsupported operation")
