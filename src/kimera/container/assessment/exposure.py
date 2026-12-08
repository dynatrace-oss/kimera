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
from http import HTTPStatus
from typing import Literal

from kubernetes import client
from kubernetes.client.exceptions import ApiException
from pydantic import BaseModel, ConfigDict

from kimera.domain.workload_identity import WorkloadIdentity

Declaration = Literal["TRUE", "FALSE", "UNKNOWN"]
_LABEL = r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?"
_SUBDOMAIN = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")
_MAX_LABEL = 63
_MAX_SUBDOMAIN = 253
_UNAVAILABLE = {HTTPStatus.UNAUTHORIZED, HTTPStatus.FORBIDDEN, HTTPStatus.NOT_FOUND}


class ExposureContext(BaseModel):
    """Current Pod and Service declarations for one identified container."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    host_network: Declaration
    node_port_selected: Declaration
    load_balancer_selected: Declaration
    privileged: Declaration
    allow_privilege_escalation: Declaration
    run_as_non_root: Declaration
    read_only_root_filesystem: Declaration


_NO_EVIDENCE = ExposureContext.model_validate(
    dict.fromkeys(ExposureContext.model_fields, "UNKNOWN")
)


def _declared(value: bool | None) -> Declaration:
    if value is None:
        return "UNKNOWN"
    return "TRUE" if value else "FALSE"


def _selected(
    services: client.V1ServiceList | None, namespace: str, labels: dict[str, str] | None, kind: str
) -> Declaration:
    if services is None or services.items is None:
        return "UNKNOWN"
    meta = services.metadata
    incomplete = meta is None or bool(
        meta._continue or meta.remaining_item_count or meta.shard_info
    )
    for service in services.items:
        if service.metadata and service.metadata.namespace not in (None, namespace):
            incomplete = True
            continue
        spec = service.spec
        if spec is None:
            incomplete = True
            continue
        if not spec.selector or spec.type not in (None, "", kind):
            continue
        if labels is not None and not spec.selector.items() <= labels.items():
            continue
        if spec.type == kind and labels is not None:
            return "TRUE"
        incomplete = True
    return "UNKNOWN" if incomplete else "FALSE"


def evaluate_exposure(identity: WorkloadIdentity, api: client.CoreV1Api) -> ExposureContext:
    """Read declarations using the caller's client for the identity's cluster."""
    namespace, name = identity.namespace, identity.pod_name
    if len(namespace) > _MAX_LABEL or not re.fullmatch(_LABEL, namespace):
        raise ValueError("Invalid Kubernetes namespace")
    if len(name) > _MAX_SUBDOMAIN or not _SUBDOMAIN.fullmatch(name):
        raise ValueError("Invalid Kubernetes Pod name")

    try:
        pod = api.read_namespaced_pod(name=name, namespace=namespace)
    except ApiException as exc:
        if exc.status in _UNAVAILABLE:
            return _NO_EVIDENCE
        raise

    if pod is None or pod.metadata is None or pod.spec is None:
        return _NO_EVIDENCE
    meta, spec = pod.metadata, pod.spec
    if (meta.namespace, meta.name, meta.uid) != (namespace, name, identity.pod_uid):
        return _NO_EVIDENCE
    containers: list[client.V1Container | client.V1EphemeralContainer] = [
        *spec.containers,
        *(spec.init_containers or ()),
        *(spec.ephemeral_containers or ()),
    ]
    matches = [container for container in containers if container.name == identity.container_name]
    if len(matches) != 1:
        return _NO_EVIDENCE

    context = matches[0].security_context
    non_root = context.run_as_non_root if context else None
    if non_root is None and spec.security_context:
        non_root = spec.security_context.run_as_non_root
    try:
        services: client.V1ServiceList | None = api.list_namespaced_service(namespace=namespace)
    except ApiException as exc:
        if exc.status not in _UNAVAILABLE:
            raise
        services = None
    return ExposureContext(
        host_network=_declared(spec.host_network),
        node_port_selected=_selected(services, namespace, meta.labels, "NodePort"),
        load_balancer_selected=_selected(services, namespace, meta.labels, "LoadBalancer"),
        privileged=_declared(context.privileged if context else None),
        allow_privilege_escalation=_declared(
            context.allow_privilege_escalation if context else None
        ),
        run_as_non_root=_declared(non_root),
        read_only_root_filesystem=_declared(context.read_only_root_filesystem if context else None),
    )
