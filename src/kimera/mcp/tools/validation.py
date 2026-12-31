# Copyright 2025 Dynatrace LLC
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

"""Validation tool logic: defense-control verification."""

import logging
from typing import Any

from ...core import policy
from . import ComposeValidationGuards, GetK8s, RequireMutation


def validate_defense(
    namespace: str,
    control_type: str,
    kubeconfig: str | None,
    *,
    get_k8s: GetK8s,
    require_mutation: RequireMutation,
    compose_validation: ComposeValidationGuards,
) -> dict[str, Any]:
    """Validate defense controls, authorizing probe-pod mutation when in scope."""
    from ...container.core.logger import SecurityLogger
    from ...container.validation.engine import validate_controls

    k8s = get_k8s(namespace, kubeconfig)
    log = SecurityLogger(logging.getLogger(f"kimera.mcp.{namespace}"))

    if control_type in ("network-policy", "admission", "all"):
        require_mutation(policy.RUN_PROBE_POD, namespace, 1)

    guard_kwargs: dict[str, Any] = {}
    guards = compose_validation(k8s, control_type)
    if guards is not None:
        guard_kwargs = {
            "mutation_writer": guards.mutation_writer,
            "run_id": guards.run_id,
            "server_dry_run_authorizer": guards.server_dry_run_authorizer,
        }

    reports = validate_controls(
        k8s=k8s,
        logger=log,
        control_type=control_type,
        output_json=False,
        **guard_kwargs,
    )

    results = []
    for report in reports:
        results.append(report.to_dict())

    total_passed = sum(r.passed for r in reports)
    total_failed = sum(r.failed for r in reports)

    return {
        "reports": results,
        "total_passed": total_passed,
        "total_failed": total_failed,
        "all_secure": total_failed == 0,
        "summary": (
            f"Validated {control_type} controls in '{namespace}': "
            f"{total_passed} passed, {total_failed} failed"
            + (" — defenses are holding" if total_failed == 0 else " — GAPS FOUND")
        ),
    }
