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

import os
import socket
import subprocess
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import Mock

import pytest
from kubernetes import client

from kimera.container.core import k8s_client
from kimera.container.core.journal import begin_run, record_applied, record_intent
from kimera.container.remediations import generator


@pytest.fixture
def pod() -> client.V1Pod:
    return client.V1Pod(
        metadata=client.V1ObjectMeta(name="ledger-0", namespace="payments"),
        spec=client.V1PodSpec(containers=[client.V1Container(name="worker")]),
        status=client.V1PodStatus(phase="Running"),
    )


@pytest.fixture
def apps(pod: client.V1Pod) -> Mock:
    deployment = client.V1Deployment(
        metadata=client.V1ObjectMeta(name="ledger", namespace="payments"),
        spec=client.V1DeploymentSpec(
            selector=client.V1LabelSelector(match_labels={"app": "ledger"}),
            template=client.V1PodTemplateSpec(spec=pod.spec),
        ),
    )
    api = Mock(spec_set=client.AppsV1Api)
    api.list_namespaced_deployment.return_value = client.V1DeploymentList(items=[deployment])
    api.list_namespaced_stateful_set.return_value = client.V1StatefulSetList(items=[])
    return api


@pytest.fixture
def core(pod: client.V1Pod) -> Mock:
    api = Mock(spec_set=client.CoreV1Api)
    api.list_namespaced_pod.return_value = client.V1PodList(items=[pod])
    api.read_namespaced_pod.return_value = pod
    api.list_namespaced_service.return_value = client.V1ServiceList(items=[])
    return api


@pytest.fixture
def network() -> Mock:
    api = Mock(spec_set=client.NetworkingV1Api)
    api.list_namespaced_network_policy.return_value = client.V1NetworkPolicyList(items=[])
    return api


@pytest.fixture
def policy_yaml() -> str:
    return (
        "apiVersion: networking.k8s.io/v1\n"
        "kind: NetworkPolicy\n"
        "metadata:\n  name: ledger-ingress\n"
        "spec:\n  podSelector:\n    matchLabels:\n      app: ledger\n  policyTypes: [Ingress]"
    )


@pytest.fixture
def completion(monkeypatch: pytest.MonkeyPatch, policy_yaml: str) -> Mock:
    reply = Mock(spec=generator.complete, return_value=f"```yaml\n{policy_yaml}\n```")
    monkeypatch.setattr(generator, "complete", reply)
    return reply


@pytest.fixture(autouse=True)
def offline(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    apps: Mock,
    core: Mock,
    network: Mock,
    completion: Mock,
) -> Iterator[None]:
    monkeypatch.chdir(tmp_path)
    for key in list(os.environ):
        if key.startswith(("KIMERA_", "DT_")):
            monkeypatch.delenv(key)
    monkeypatch.setenv("COLUMNS", "160")
    sdk = Mock(spec_set=client)
    sdk.AppsV1Api.return_value = apps
    sdk.CoreV1Api.return_value = core
    sdk.NetworkingV1Api.return_value = network
    sdk.BatchV1Api.return_value.list_namespaced_cron_job.return_value = client.V1CronJobList(
        items=[]
    )
    monkeypatch.setattr(k8s_client, "client", sdk)
    monkeypatch.setattr(k8s_client, "config", Mock(spec_set=["load_incluster_config"]))

    blocked = Mock(side_effect=AssertionError("Unexpected exec, process or network request"))
    monkeypatch.setattr(k8s_client, "stream", blocked)
    monkeypatch.setattr(subprocess, "Popen", blocked)
    monkeypatch.setattr(socket.socket, "connect", blocked)
    yield
    blocked.assert_not_called()
    core.connect_get_namespaced_pod_exec.assert_not_called()


@pytest.fixture
def applied_journal(network: Mock) -> Path:
    # f01bc5c: the apply path records intent before mutating and transitions the operation
    # to applied afterwards; one run per seed mirrors three separate CLI invocations.
    for namespace in ("payments", "payments", "billing"):
        begin_run(namespace)
        operation_id = record_intent("apply", "applied-resources", "policy.yaml", namespace)
        record_applied(operation_id, "applied")
    network.list_namespaced_network_policy.return_value = client.V1NetworkPolicyList(
        items=[
            client.V1NetworkPolicy(
                metadata=client.V1ObjectMeta(
                    name=name, labels={"app.kubernetes.io/managed-by": owner}
                )
            )
            for name, owner in (("ledger-ingress", "kimera"), ("operator-ingress", "operator"))
        ]
    )
    return Path(".kimera-state.json")
