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

import json
import socket
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from http import HTTPStatus
from unittest.mock import patch

import pytest
from kubernetes import client, config
from kubernetes.client.exceptions import ApiException
from pydantic import ValidationError
from urllib3 import HTTPResponse

from kimera.domain.workload_identity import WorkloadIdentity

HOST = "https://inventory.invalid"
IDENTITY = WorkloadIdentity.model_validate(
    {
        "cluster": "inventory",
        "namespace": "payments",
        "workload_kind": "StatefulSet",
        "workload_name": "ledger",
        "workload_uid": "ledger-owner",
        "pod_name": "ledger.0",
        "pod_uid": "ledger-original",
        "container_name": "ledger",
        "observed_at": "2026-10-28T08:00:00Z",
        "declared_image": "inventory.invalid/ledger:v2",
    }
)
BASE = f"{HOST}/api/v1/namespaces/{IDENTITY.namespace}"
POD = f"{BASE}/pods/{IDENTITY.pod_name}"
SERVICES = f"{BASE}/services"
META = {"name": IDENTITY.pod_name, "namespace": IDENTITY.namespace, "uid": IDENTITY.pod_uid}
LABELS = {"app": "ledger", "stage": "stable"}
UNKNOWN = dict.fromkeys(
    (
        "host_network",
        "node_port_selected",
        "load_balancer_selected",
        "privileged",
        "allow_privilege_escalation",
        "run_as_non_root",
        "read_only_root_filesystem",
    ),
    "UNKNOWN",
)


def _pod(metadata: Mapping[str, object] | None = None, /, **spec: object) -> dict[str, object]:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": META | {"labels": LABELS} if metadata is None else metadata,
        "spec": {"containers": [{"name": "ledger"}], **spec},
    }


def _services(*specs: Mapping[str, object], **meta: object) -> dict[str, object]:
    return {
        "apiVersion": "v1",
        "kind": "ServiceList",
        "metadata": meta,
        "items": [{"metadata": {"namespace": IDENTITY.namespace}, "spec": spec} for spec in specs],
    }


@contextmanager
def _api(*responses: tuple[str, int, Mapping[str, object] | None]) -> Iterator[client.CoreV1Api]:
    pending = list(responses)

    def request(method: str, url: str, **kwargs: object) -> HTTPResponse:
        assert pending, f"Unexpected request: {method} {url}"
        expected, status, payload = pending.pop(0)
        assert (method, url) == ("GET", expected)
        assert not kwargs.get("fields")
        return HTTPResponse(
            body=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            status=status,
            reason=HTTPStatus(status).phrase,
        )

    with client.ApiClient(client.Configuration(host=HOST)) as transport:
        api = client.CoreV1Api(transport)
        forbidden = AssertionError("Only the supplied Kubernetes client may read")
        with (
            patch.object(transport.rest_client.pool_manager, "request", side_effect=request),
            patch.object(client.CoreV1Api, "__init__", side_effect=forbidden),
            patch.object(config, "load_kube_config", side_effect=forbidden),
            patch.object(config, "load_incluster_config", side_effect=forbidden),
            patch.object(socket, "getaddrinfo", side_effect=forbidden),
            patch.object(socket.socket, "connect", side_effect=forbidden),
        ):
            yield api
        assert not pending, f"Missing requests: {pending}"


def test_read_declared_settings_for_the_identified_container() -> None:
    from kimera.container.assessment.exposure import evaluate_exposure

    negative = {"node_port_selected": "FALSE", "load_balancer_selected": "FALSE"}
    for kind in ("containers", "initContainers", "ephemeralContainers"):
        settings = {
            "privileged": True,
            "allowPrivilegeEscalation": False,
            "runAsNonRoot": False,
            "readOnlyRootFilesystem": True,
        }
        decoy = {"name": "sidecar", "securityContext": {"privileged": False}}
        target = {"name": "ledger", "securityContext": settings}
        pod = _pod(
            hostNetwork=False,
            securityContext={"runAsNonRoot": True},
            **(
                {"containers": [decoy, target]}
                if kind == "containers"
                else {"containers": [decoy], kind: [target]}
            ),
        )
        with _api((POD, 200, pod), (SERVICES, 200, _services())) as api:
            result = evaluate_exposure(IDENTITY, api)
        expected = negative | {
            "host_network": "FALSE",
            "privileged": "TRUE",
            "allow_privilege_escalation": "FALSE",
            "run_as_non_root": "FALSE",
            "read_only_root_filesystem": "TRUE",
        }
        assert json.loads(result.model_dump_json()) == expected
        for field in expected:
            with pytest.raises(ValidationError):
                setattr(result, field, "UNKNOWN")
        with pytest.raises(ValidationError):
            type(result).model_validate(expected | {"verdict": "passed"})
    context = {
        "privileged": False,
        "allowPrivilegeEscalation": True,
        "runAsNonRoot": True,
        "readOnlyRootFilesystem": False,
    }
    pod = _pod(containers=[{"name": "ledger", "securityContext": context}])
    with _api((POD, 200, pod), (SERVICES, 200, _services())) as api:
        assert evaluate_exposure(IDENTITY, api).model_dump(mode="json") == negative | {
            "host_network": "UNKNOWN",
            "privileged": "FALSE",
            "allow_privilege_escalation": "TRUE",
            "run_as_non_root": "TRUE",
            "read_only_root_filesystem": "FALSE",
        }
    for pod_context, inherited in (
        ({}, "UNKNOWN"),
        ({"runAsNonRoot": False}, "FALSE"),
        ({"runAsNonRoot": True}, "TRUE"),
    ):
        with _api(
            (POD, 200, _pod(securityContext=pod_context)), (SERVICES, 200, _services())
        ) as api:
            assert evaluate_exposure(IDENTITY, api).model_dump(mode="json") == (
                UNKNOWN | negative | {"run_as_non_root": inherited}
            )


def test_reject_evidence_for_a_different_container_identity() -> None:
    from kimera.container.assessment.exposure import evaluate_exposure

    pods: list[dict[str, object]] = [
        _pod(containers=[{"name": "other"}]),
        _pod(initContainers=[{"name": "ledger"}]),
        {"metadata": META},
        {"spec": {"containers": [{"name": "ledger"}]}},
    ]
    for key in META:
        pods.extend(
            (_pod({**META, key: "different"}), _pod({k: v for k, v in META.items() if k != key}))
        )
    for pod in pods:
        with _api((POD, 200, pod)) as api:
            assert evaluate_exposure(IDENTITY, api).model_dump(mode="json") == UNKNOWN
    for field in ("namespace", "pod_name"):
        invalid = ["../other", "%2e%2e", ".", "..", "p/q", "A", "-a", "a-", "a\n", "a?b"]
        invalid += ["a.b", "a" * 64] if field == "namespace" else ["a..b", "a.", "a" * 254]
        for value in invalid:
            identity = IDENTITY.model_copy(update={field: value})
            with _api() as api, pytest.raises(ValueError):
                evaluate_exposure(identity, api)


def test_distinguish_service_types_and_exact_selectors() -> None:
    from kimera.container.assessment.exposure import evaluate_exposure

    for selected_type, node, lb in (
        ("LoadBalancer", "FALSE", "TRUE"),
        ("NodePort", "TRUE", "FALSE"),
        ("ExternalName", "FALSE", "FALSE"),
    ):
        services = _services(
            {"type": selected_type, "selector": LABELS},
            {"type": "ClusterIP", "selector": LABELS},
            {"type": "LoadBalancer", "selector": {}},
            {"type": "NodePort"},
            {"type": "LoadBalancer", "selector": {"zone": ""}},
            {"type": "NodePort", "selector": {"app": "ledger", "stage": "old"}},
        )
        with _api((POD, 200, _pod()), (SERVICES, 200, services)) as api:
            assert evaluate_exposure(IDENTITY, api).model_dump(mode="json") == (
                UNKNOWN | {"node_port_selected": node, "load_balancer_selected": lb}
            )


def test_preserve_uncertainty_in_incomplete_evidence() -> None:
    from kimera.container.assessment.exposure import evaluate_exposure

    node = {"type": "NodePort", "selector": {"app": "ledger"}}
    untyped = {"selector": LABELS}
    foreign = {"metadata": {"namespace": "other"}, "spec": node}
    missing_forms: tuple[dict[str, None], ...] = ({}, {"items": None})
    for missing in missing_forms:
        malformed: dict[str, object] = {
            "kind": "ServiceList",
            "apiVersion": "v1",
            "metadata": {},
            **missing,
        }
        with (
            _api((POD, 200, _pod()), (SERVICES, 200, malformed)) as api,
            pytest.raises(ValueError, match="items"),
        ):
            evaluate_exposure(IDENTITY, api)
    cases: list[tuple[dict[str, object], dict[str, object] | None, str, str]] = [
        (_pod(hostNetwork=True), None, "UNKNOWN", "UNKNOWN"),
        (_pod(hostNetwork=True), _services(), "FALSE", "FALSE"),
        (_pod(hostNetwork=True), {"items": []}, "UNKNOWN", "UNKNOWN"),
        (_pod(hostNetwork=True), {"items": [{"spec": node}]}, "TRUE", "UNKNOWN"),
        (_pod(hostNetwork=True), _services(node, **{"continue": "page2"}), "TRUE", "UNKNOWN"),
        (_pod(hostNetwork=True), _services(remainingItemCount=2), "UNKNOWN", "UNKNOWN"),
        (
            _pod(hostNetwork=True),
            _services(node, shardInfo={"selector": "shard"}),
            "TRUE",
            "UNKNOWN",
        ),
        (_pod(hostNetwork=True), _services(node, untyped), "TRUE", "UNKNOWN"),
        (_pod(hostNetwork=True), _services() | {"items": [foreign]}, "UNKNOWN", "UNKNOWN"),
        (_pod(hostNetwork=True), _services() | {"items": [{}]}, "UNKNOWN", "UNKNOWN"),
        (_pod(hostNetwork=True), _services({"selector": {"stage": "old"}}), "FALSE", "FALSE"),
        (_pod(META, hostNetwork=True), _services(node), "UNKNOWN", "FALSE"),
        (_pod({**META, "labels": {}}, hostNetwork=True), _services(node), "FALSE", "FALSE"),
    ]
    for pod, services, node_state, lb_state in cases:
        with _api((POD, 200, pod), (SERVICES, 200, services)) as api:
            assert evaluate_exposure(IDENTITY, api).model_dump(mode="json") == (
                UNKNOWN
                | {
                    "host_network": "TRUE",
                    "node_port_selected": node_state,
                    "load_balancer_selected": lb_state,
                }
            )


def test_keep_permission_failures_distinct_from_negative_evidence() -> None:
    from kimera.container.assessment.exposure import evaluate_exposure

    status = {"kind": "Status", "message": "private text"}
    for code in (401, 403, 404):
        with _api((POD, code, status)) as api:
            assert evaluate_exposure(IDENTITY, api).model_dump(mode="json") == UNKNOWN
    for code in (401, 403, 404):
        with _api((POD, 200, _pod(hostNetwork=False)), (SERVICES, code, status)) as api:
            assert evaluate_exposure(IDENTITY, api).model_dump(mode="json") == (
                UNKNOWN | {"host_network": "FALSE"}
            )
    for requests in ([(POD, 500, status)], [(POD, 200, _pod()), (SERVICES, 503, status)]):
        with _api(*requests) as api, pytest.raises(ApiException) as error:
            evaluate_exposure(IDENTITY, api)
        assert error.value.status == requests[-1][1]
