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

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from kubernetes.client import V1DaemonSet, V1DeleteOptions, V1NetworkPolicy, V1Pod, V1Preconditions
from kubernetes.client.rest import ApiException

from kimera.container.core.exceptions import K8sError, PermissionDeniedError

from .k8s_meta import meta_name

if TYPE_CHECKING:
    from .k8s_client import K8sClient

_DELETE_BODY_UNSET = object()


def _delete_options(uid: str | None, resource_version: str | None) -> V1DeleteOptions | None:
    """Build delete preconditions when a UID or resourceVersion is supplied."""
    if uid is None and resource_version is None:
        return None
    return V1DeleteOptions(
        preconditions=V1Preconditions(uid=uid, resource_version=resource_version)
    )


def _create_resource(
    k8s: "K8sClient",
    select_api: Callable[["K8sClient"], Callable[..., object]],
    *,
    kind: str,
    namespace: str | None,
    body: dict[str, Any],
    dry_run: bool,
) -> bool:
    name = _object_name(body)
    suffix = f" in {namespace}" if namespace is not None else ""
    api_create = select_api(k8s)
    try:
        if dry_run:
            k8s.logger.info(f"DRY RUN: Would create {kind} {name}{suffix}")
            return True
        if namespace is None:
            api_create(body=body)
        else:
            api_create(namespace=namespace, body=body)
        k8s.logger.success(f"Created {kind} {name}{suffix}")
        return True
    except ApiException as e:
        if e.status == 409:
            k8s.logger.info(f"{kind} {name} already exists{suffix}")
            return True
        k8s.logger.error(f"Failed to create {kind} {name}: {e}")
        return False


def _delete_resource(
    k8s: "K8sClient",
    select_api: Callable[["K8sClient"], Callable[..., object]],
    *,
    kind: str,
    name: str,
    namespace: str | None,
    body: object = _DELETE_BODY_UNSET,
) -> bool:
    try:
        kwargs: dict[str, Any] = {"name": name}
        if namespace is not None:
            kwargs["namespace"] = namespace
        if body is not _DELETE_BODY_UNSET:
            kwargs["body"] = body
        select_api(k8s)(**kwargs)
        suffix = f" from {namespace}" if namespace is not None else ""
        k8s.logger.success(f"Deleted {kind} {name}{suffix}")
        return True
    except ApiException as e:
        if e.status == 404:
            suffix = f" in {namespace}" if namespace is not None else ""
            k8s.logger.info(f"{kind} {name} not found{suffix}")
            return True
        k8s.logger.error(f"Failed to delete {kind} {name}: {e}")
        return False


def _resource_exists(
    api_read: Callable[..., object], *, kind: str, name: str, namespace: str
) -> bool:
    try:
        api_read(name=name, namespace=namespace)
        return True
    except ApiException as e:
        if e.status == 404:
            return False
        raise K8sError(f"Failed to check {kind} {name}: {e}") from e


def _object_name(body: dict[str, Any]) -> str:
    return str(body.get("metadata", {}).get("name", "unknown"))


def _namespaced_create_method(
    kind: str, select_api: Callable[["K8sClient"], Callable[..., object]]
) -> Callable[..., bool]:
    def create(
        k8s: "K8sClient",
        body: dict[str, Any],
        namespace: str | None = None,
        dry_run: bool = False,
    ) -> bool:
        ns = namespace or k8s.namespace
        return _create_resource(
            k8s, select_api, kind=kind, namespace=ns, body=body, dry_run=dry_run
        )

    create.__doc__ = f"Create a {kind} from a dict body."
    return create


def _namespaced_delete_method(
    kind: str, select_api: Callable[["K8sClient"], Callable[..., object]], *, preconditions: bool
) -> Callable[..., bool]:
    if preconditions:

        def delete_preconditioned(
            k8s: "K8sClient",
            name: str,
            namespace: str | None = None,
            *,
            uid: str | None = None,
            resource_version: str | None = None,
        ) -> bool:
            return _delete_resource(
                k8s,
                select_api,
                kind=kind,
                name=name,
                namespace=namespace or k8s.namespace,
                body=_delete_options(uid, resource_version),
            )

        delete_preconditioned.__doc__ = (
            f"Delete a {kind}, optionally guarded by object preconditions."
        )
        return delete_preconditioned

    def delete(k8s: "K8sClient", name: str, namespace: str | None = None) -> bool:
        return _delete_resource(
            k8s, select_api, kind=kind, name=name, namespace=namespace or k8s.namespace
        )

    delete.__doc__ = f"Delete a {kind} by name."
    return delete


def _cluster_create_method(
    kind: str, select_api: Callable[["K8sClient"], Callable[..., object]]
) -> Callable[..., bool]:
    def create(k8s: "K8sClient", body: dict[str, Any], dry_run: bool = False) -> bool:
        return _create_resource(
            k8s, select_api, kind=kind, namespace=None, body=body, dry_run=dry_run
        )

    create.__doc__ = f"Create a {kind} from a dict body."
    return create


def _cluster_delete_method(
    kind: str, select_api: Callable[["K8sClient"], Callable[..., object]]
) -> Callable[..., bool]:
    def delete(k8s: "K8sClient", name: str) -> bool:
        return _delete_resource(k8s, select_api, kind=kind, name=name, namespace=None)

    delete.__doc__ = f"Delete a {kind} by name."
    return delete


def _exists_method(
    kind: str, select_api: Callable[["K8sClient"], Callable[..., object]]
) -> Callable[..., bool]:
    def exists(k8s: "K8sClient", name: str, namespace: str | None = None) -> bool:
        return _resource_exists(
            select_api(k8s), kind=kind, name=name, namespace=namespace or k8s.namespace
        )

    exists.__doc__ = f"Check if a {kind} exists."
    return exists


def find_pod_for_service(k8s: "K8sClient", service: str) -> str | None:
    """Find running pod for a service."""
    strategies = [
        {"app.kubernetes.io/name": service},
        {"app": service},
        {"component": service},
        {"service": service},
        {"name": service},
    ]
    for labels in strategies:
        pods = _get_pods_by_labels(k8s, labels)
        if pods:
            return meta_name(pods[0].metadata)
    try:
        all_pods = k8s.v1.list_namespaced_pod(k8s.namespace)
        for pod in all_pods.items:
            name = meta_name(pod.metadata)
            if name.startswith(service) and pod.status and pod.status.phase == "Running":
                return name
    except ApiException:
        pass
    return None


def _get_pods_by_labels(k8s: "K8sClient", labels: dict[str, str]) -> list[V1Pod]:
    label_selector = ",".join(f"{key}={value}" for key, value in labels.items())
    try:
        pod_list = k8s.v1.list_namespaced_pod(k8s.namespace, label_selector=label_selector)
        return [pod for pod in pod_list.items if pod.status and pod.status.phase == "Running"]
    except ApiException:
        return []


def list_network_policies(k8s: "K8sClient", namespace: str | None = None) -> list[V1NetworkPolicy]:
    """List all network policies in a namespace."""
    ns = namespace or k8s.namespace
    try:
        result = k8s.networking_v1.list_namespaced_network_policy(ns)
        return list(result.items)
    except ApiException as e:
        raise K8sError(f"Failed to list network policies in {ns}: {e}") from e


def get_daemonset(k8s: "K8sClient", name: str, namespace: str | None = None) -> V1DaemonSet | None:
    """Get a DaemonSet, returning None only for a genuine absence."""
    ns = namespace or k8s.namespace
    try:
        return k8s.apps_v1.read_namespaced_daemon_set(name, ns)
    except ApiException as e:
        if e.status == 404:
            return None
        if e.status == 403:
            raise PermissionDeniedError(f"Forbidden: read daemonset {name} in {ns}") from e
        raise K8sError(f"Failed to get DaemonSet {name}: {e}") from e


create_network_policy = _namespaced_create_method(
    "NetworkPolicy", lambda k8s: k8s.networking_v1.create_namespaced_network_policy
)
delete_network_policy = _namespaced_delete_method(
    "NetworkPolicy",
    lambda k8s: k8s.networking_v1.delete_namespaced_network_policy,
    preconditions=True,
)
network_policy_exists = _exists_method(
    "NetworkPolicy", lambda k8s: k8s.networking_v1.read_namespaced_network_policy
)
create_daemonset = _namespaced_create_method(
    "DaemonSet", lambda k8s: k8s.apps_v1.create_namespaced_daemon_set
)
delete_daemonset = _namespaced_delete_method(
    "DaemonSet", lambda k8s: k8s.apps_v1.delete_namespaced_daemon_set, preconditions=False
)
daemonset_exists = _exists_method("DaemonSet", lambda k8s: k8s.apps_v1.read_namespaced_daemon_set)
create_service_account = _namespaced_create_method(
    "ServiceAccount", lambda k8s: k8s.v1.create_namespaced_service_account
)
delete_service_account = _namespaced_delete_method(
    "ServiceAccount",
    lambda k8s: k8s.v1.delete_namespaced_service_account,
    preconditions=True,
)
create_cluster_role = _cluster_create_method(
    "ClusterRole", lambda k8s: k8s.rbac_v1.create_cluster_role
)
delete_cluster_role = _cluster_delete_method(
    "ClusterRole", lambda k8s: k8s.rbac_v1.delete_cluster_role
)
create_cluster_role_binding = _cluster_create_method(
    "ClusterRoleBinding", lambda k8s: k8s.rbac_v1.create_cluster_role_binding
)
delete_cluster_role_binding = _cluster_delete_method(
    "ClusterRoleBinding", lambda k8s: k8s.rbac_v1.delete_cluster_role_binding
)
