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

from kubernetes import client

from kimera.domain.mutation import MutationFamily

from .preflight import PermissionReview, PreflightDenied


def recovery_permission_reviews(
    namespace: str, mutation_families: frozenset[MutationFamily]
) -> tuple[PermissionReview, ...]:
    """Return recovery-only reviews absent from the experiment admission matrix."""
    reviews = [
        PermissionReview(api_group="", resource="pods", verb="get", namespace=namespace),
        PermissionReview(api_group="", resource="pods", verb="list", namespace=namespace),
        PermissionReview(api_group="", resource="configmaps", verb="get", namespace=namespace),
        PermissionReview(api_group="", resource="configmaps", verb="list", namespace=namespace),
    ]
    deployment_families = {MutationFamily.MUTATE_DEPLOYMENT, MutationFamily.MUTATE_RBAC}
    if mutation_families & deployment_families:
        reviews.append(
            PermissionReview(
                api_group="apps", resource="deployments", verb="update", namespace=namespace
            )
        )
    if MutationFamily.MUTATE_NAMESPACE in mutation_families:
        reviews.append(
            PermissionReview(
                api_group="",
                resource="namespaces",
                verb="update",
                namespace=None,
                name=namespace,
            )
        )
    return tuple(reviews)


def verify_recovery_permissions(
    authorization_api: Any, *, namespace: str, mutation_families: frozenset[MutationFamily]
) -> None:
    """Verify the additional permissions used only by observation-based recovery."""
    for review in recovery_permission_reviews(namespace, mutation_families):
        attributes = client.V1ResourceAttributes(
            group=review.api_group,
            resource=review.resource,
            verb=review.verb,
            namespace=review.namespace,
            subresource=review.subresource,
            name=review.name,
        )
        body = client.V1SelfSubjectAccessReview(
            spec=client.V1SelfSubjectAccessReviewSpec(resource_attributes=attributes)
        )
        try:
            response = authorization_api.create_self_subject_access_review(body)
        except Exception as exc:
            raise PreflightDenied("SelfSubjectAccessReview failed") from exc
        allowed = getattr(getattr(response, "status", None), "allowed", None)
        if allowed is not True:
            raise PreflightDenied("a required Kubernetes permission is denied")
