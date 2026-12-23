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

from collections.abc import Callable, Iterable
from typing import Any, Literal

from kubernetes import client
from pydantic import BaseModel, ConfigDict

from kimera.domain.environment import AuthenticatedCaller

from .credentials import CredentialMode, CredentialSelectionError, select_credentials
from .credentials import selected_context_exists as kubeconfig_context_exists
from .lock_store import environment_lock_name


class PreflightDenied(Exception):  # noqa: N818 - name is pinned by the test contract
    """Raised when environment, caller, permission, or tenant verification fails closed."""


class VerifiedEnvironment(BaseModel):
    """Live environment identity verified for one invocation."""

    model_config = ConfigDict(frozen=True)

    cluster_uid: str
    namespace_name: str
    namespace_uid: str


class VerifiedCaller(AuthenticatedCaller):
    """Authenticated caller identity verified for one invocation."""


class PermissionReview(BaseModel):
    """One exact SelfSubjectAccessReview resource tuple."""

    model_config = ConfigDict(frozen=True)

    api_group: str
    resource: str
    verb: str
    namespace: str | None
    subresource: str | None = None
    name: str | None = None


def _review(
    api_group: str,
    resource: str,
    verb: str,
    namespace: str | None,
    name: str | None = None,
) -> PermissionReview:
    return PermissionReview(
        api_group=api_group, resource=resource, verb=verb, namespace=namespace, name=name
    )


def _family_value(family: object) -> str:
    return str(getattr(family, "value", family))


def _verb_reviews(
    api_group: str, resource: str, namespace: str | None, verbs: Iterable[str]
) -> set[PermissionReview]:
    return {_review(api_group, resource, verb, namespace) for verb in verbs}


def permission_matrix(profile: Any) -> dict[str, Iterable[PermissionReview]]:
    """Build the exact access-review matrix for enabled families and guard operations."""
    namespace = str(profile.namespace.name)
    lock_name = environment_lock_name(str(profile.cluster.uid), str(profile.namespace.uid))
    enabled = {_family_value(family) for family in profile.mutation_families}
    create_delete = ("create", "delete")

    matrix: dict[str, Iterable[PermissionReview]] = {}
    if "mutate_deployment" in enabled:
        matrix["mutate_deployment"] = {_review("apps", "deployments", "patch", namespace)}
    if "mutate_network_policy" in enabled:
        matrix["mutate_network_policy"] = _verb_reviews(
            "networking.k8s.io", "networkpolicies", namespace, create_delete
        )
    if "mutate_rbac" in enabled:
        matrix["mutate_rbac"] = (
            _verb_reviews("rbac.authorization.k8s.io", "roles", namespace, create_delete)
            | _verb_reviews("rbac.authorization.k8s.io", "rolebindings", namespace, create_delete)
            | _verb_reviews("", "serviceaccounts", namespace, create_delete)
            | {_review("apps", "deployments", "patch", namespace)}
        )
    if "mutate_namespace" in enabled:
        matrix["mutate_namespace"] = {_review("", "namespaces", "patch", None, namespace)}
    if "run_probe_pod" in enabled:
        matrix["run_probe_pod"] = _verb_reviews("", "pods", namespace, create_delete)

    matrix["guard_lock"] = {
        _review("", "configmaps", "create", namespace),
        _review("", "configmaps", "get", namespace),
        _review("", "configmaps", "update", namespace, lock_name),
        _review("", "configmaps", "delete", namespace, lock_name),
    }
    matrix["guard_baseline_probe"] = _verb_reviews("", "pods", namespace, create_delete)
    inventory = {_review("", "namespaces", "get", None)}
    for api_group, resource in (
        ("apps", "deployments"),
        ("networking.k8s.io", "networkpolicies"),
        ("", "serviceaccounts"),
        ("rbac.authorization.k8s.io", "roles"),
        ("rbac.authorization.k8s.io", "rolebindings"),
    ):
        inventory.update(_verb_reviews(api_group, resource, namespace, ("get", "list")))
    matrix["guard_baseline_inventory"] = inventory
    return matrix


class PreflightVerifier:
    """Verify exact environment, caller, permission, and tenant preconditions."""

    def __init__(
        self,
        *,
        profile: Any,
        core_api: Any,
        authentication_api: Any,
        authorization_api: Any,
        admission: Literal["experiment", "recovery"] = "experiment",
        tenant_binding: Callable[[], bool] = lambda: False,
    ) -> None:
        """Configure API dependencies and the admission mode."""
        if admission not in ("experiment", "recovery"):
            raise ValueError("admission must be experiment or recovery")
        self.profile = profile
        self.core_api = core_api
        self.authentication_api = authentication_api
        self.authorization_api = authorization_api
        self.admission = admission
        self.tenant_binding = tenant_binding

    def verify_environment_identity(
        self, *, target_namespace: str, selected_context_exists: bool | None = None
    ) -> VerifiedEnvironment:
        """Verify exact context, cluster UID, namespace name, and namespace UID."""
        try:
            selection = select_credentials(self.profile)
        except CredentialSelectionError as e:
            raise PreflightDenied("profile credential selection is invalid") from e
        if selected_context_exists is None:
            selected_context_exists = kubeconfig_context_exists(selection)
        if selection.mode is CredentialMode.KUBECONFIG and selected_context_exists is not True:
            raise PreflightDenied("selected kubeconfig context does not exist")
        if target_namespace != self.profile.namespace.name:
            raise PreflightDenied("target namespace differs from the authorized namespace")

        try:
            kube_system = self.core_api.read_namespace("kube-system")
            namespace = self.core_api.read_namespace(target_namespace)
        except Exception as e:
            raise PreflightDenied("environment identity lookup failed") from e

        cluster_uid = getattr(getattr(kube_system, "metadata", None), "uid", None)
        namespace_name = getattr(getattr(namespace, "metadata", None), "name", None)
        namespace_uid = getattr(getattr(namespace, "metadata", None), "uid", None)
        if cluster_uid != self.profile.cluster.uid:
            raise PreflightDenied("cluster UID differs from the authorized environment")
        if namespace_name != self.profile.namespace.name:
            raise PreflightDenied("namespace name differs from the authorized environment")
        if namespace_uid != self.profile.namespace.uid:
            raise PreflightDenied("namespace UID differs from the authorized environment")
        return VerifiedEnvironment(
            cluster_uid=str(cluster_uid),
            namespace_name=str(namespace_name),
            namespace_uid=str(namespace_uid),
        )

    def verify_caller(self, *, run_creator_username: str | None = None) -> VerifiedCaller:
        """Verify exact SelfSubjectReview caller predicates and optional creator continuity."""
        review = client.V1SelfSubjectReview()
        try:
            response = self.authentication_api.create_self_subject_review(review)
        except Exception as e:
            raise PreflightDenied("SelfSubjectReview failed") from e

        status = getattr(response, "status", None)
        user_info = getattr(status, "user_info", None) if status is not None else None
        username = getattr(user_info, "username", None) if user_info is not None else None
        if not isinstance(username, str) or not username:
            raise PreflightDenied("SelfSubjectReview returned a malformed caller identity")
        groups = getattr(user_info, "groups", None)
        extra = getattr(user_info, "extra", None)
        live_groups = [] if groups is None else groups
        live_extra = {} if extra is None else extra
        if not isinstance(live_groups, list) or not all(
            isinstance(group, str) for group in live_groups
        ):
            raise PreflightDenied("SelfSubjectReview returned malformed groups")
        if not isinstance(live_extra, dict):
            raise PreflightDenied("SelfSubjectReview returned malformed identity extras")

        lowered_keys: set[str] = set()
        for key, values in live_extra.items():
            if not isinstance(key, str) or not isinstance(values, list):
                raise PreflightDenied("SelfSubjectReview returned malformed identity extras")
            if not all(isinstance(value, str) for value in values):
                raise PreflightDenied("SelfSubjectReview returned malformed identity extras")
            if len(values) != len(set(values)):
                raise PreflightDenied("SelfSubjectReview returned duplicate identity extra values")
            lowered = key.lower()
            if lowered in lowered_keys:
                raise PreflightDenied("SelfSubjectReview returned colliding identity extra keys")
            lowered_keys.add(lowered)

        caller = AuthenticatedCaller(
            username=username,
            groups=tuple(live_groups),
            extra={key: tuple(values) for key, values in live_extra.items()},
        )
        if not self.profile.caller.matches(caller):
            raise PreflightDenied("authenticated caller does not match the authorized predicates")
        if run_creator_username is not None and username != run_creator_username:
            raise PreflightDenied("authenticated username differs from the run creator")
        return VerifiedCaller(
            username=username,
            groups=tuple(live_groups),
            extra={key: tuple(values) for key, values in live_extra.items()},
        )

    def verify_permissions(self) -> None:
        """Verify every exact permission required by enabled families and guard operations."""
        reviews = {
            review
            for family_reviews in permission_matrix(self.profile).values()
            for review in family_reviews
        }
        for review in reviews:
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
                response = self.authorization_api.create_self_subject_access_review(body)
            except Exception as e:
                raise PreflightDenied("SelfSubjectAccessReview failed") from e
            allowed = getattr(getattr(response, "status", None), "allowed", None)
            if allowed is not True:
                raise PreflightDenied("a required Kubernetes permission is denied")

    def verify_tenant_binding(self) -> None:
        """Verify the experiment-mode Dynatrace tenant binding."""
        if self.admission != "experiment":
            return
        try:
            bound = self.tenant_binding()
        except Exception as e:
            raise PreflightDenied("Dynatrace tenant binding verification failed") from e
        if bound is not True:
            raise PreflightDenied("Dynatrace tenant binding verification failed")

    def verify(self, *, target_namespace: str) -> None:
        """Run the complete per-invocation preflight sequence."""
        self.verify_environment_identity(target_namespace=target_namespace)
        self.verify_caller()
        self.verify_permissions()
        self.verify_tenant_binding()
