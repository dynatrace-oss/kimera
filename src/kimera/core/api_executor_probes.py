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

"""Non-persisted authorization probes for API-mode techniques."""

import logging
from typing import Any

from ..container.core.k8s_client import K8sClient
from .findings import TechniqueResult

logger = logging.getLogger(__name__)


def _parse_permissions(declared: Any) -> list[tuple[str, str]]:
    """Split "<verb> <resource>" entries into (resource, verb) pairs.

    Malformed entries are dropped rather than probed, since a half-parsed pair
    would query a resource nobody asked about.
    """
    checks: list[tuple[str, str]] = []
    for entry in declared or []:
        parts = str(entry).split()
        if len(parts) != 2:
            logger.warning("Ignoring malformed permission entry %r", entry)
            continue
        verb, resource = parts
        checks.append((resource, verb))
    return checks


def _handle_permission_probe(
    k8s: K8sClient,
    api_call: dict[str, Any],
    result: TechniqueResult,
) -> None:
    """Probe permissions via SelfSubjectAccessReview — zero Falco alerts."""
    from kubernetes.client import (
        AuthorizationV1Api,
        V1ResourceAttributes,
        V1SelfSubjectAccessReview,
        V1SelfSubjectAccessReviewSpec,
    )

    auth_api = AuthorizationV1Api(api_client=k8s.v1.api_client)

    checks = _parse_permissions(api_call.get("permissions"))
    if not checks:
        result.not_attempted.append(
            "selfsubjectaccessreviews declared no 'permissions' list to probe"
        )
        return

    allowed: list[str] = []
    denied: list[str] = []

    for resource, verb in checks:
        parts = resource.split("/", 1)
        attrs = V1ResourceAttributes(
            namespace=k8s.namespace,
            verb=verb,
            resource=parts[0],
            subresource=parts[1] if len(parts) > 1 else "",
        )
        spec = V1SelfSubjectAccessReviewSpec(resource_attributes=attrs)
        review = V1SelfSubjectAccessReview(spec=spec)
        resp = auth_api.create_self_subject_access_review(review)
        perm_str = f"{verb} {resource}"
        if resp.status and resp.status.allowed:
            allowed.append(perm_str)
        else:
            denied.append(perm_str)

    result.success = True
    result.evidence.append(f"Permissions mapped: {len(allowed)} allowed, {len(denied)} denied")

    if allowed:
        result.evidence.append(f"DANGEROUS_PERMISSIONS: {', '.join(allowed)}")
        result.impact.append(f"Identity has {len(allowed)} dangerous permissions")
    else:
        result.evidence.append("No dangerous permissions found")
