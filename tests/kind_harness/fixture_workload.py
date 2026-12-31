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
from pathlib import Path

import yaml

from .kind_cluster import SENTINEL_IMAGE, WORKLOAD_IMAGE
from .process import executable, run_argv


def install_fixture_workload(
    harness_kubeconfig: Path, namespace: str, external_namespace: str
) -> str:
    """Create the harness workload and return the external sentinel pod IP."""
    kubectl = executable("kubectl")
    manifest = yaml.safe_dump_all(
        [
            {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": namespace}},
            {
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": external_namespace},
            },
            {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "kind-harness-target",
                    "namespace": namespace,
                    "labels": {"app": "kind-harness-target"},
                },
                "spec": {
                    "replicas": 1,
                    "selector": {"matchLabels": {"app": "kind-harness-target"}},
                    "template": {
                        "metadata": {"labels": {"app": "kind-harness-target"}},
                        "spec": {
                            "containers": [
                                {
                                    "name": "application",
                                    "image": WORKLOAD_IMAGE,
                                    "ports": [{"containerPort": 80}],
                                    "resources": {
                                        "requests": {"cpu": "10m", "memory": "32Mi"},
                                        "limits": {"cpu": "100m", "memory": "96Mi"},
                                    },
                                    "securityContext": {
                                        "allowPrivilegeEscalation": False,
                                        "privileged": False,
                                    },
                                    "readinessProbe": {
                                        "httpGet": {"path": "/", "port": 80},
                                        "periodSeconds": 2,
                                        "timeoutSeconds": 1,
                                    },
                                }
                            ]
                        },
                    },
                },
            },
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "kind-harness-target", "namespace": namespace},
                "spec": {
                    "selector": {"app": "kind-harness-target"},
                    "ports": [{"port": 80, "targetPort": 80}],
                },
            },
            {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "kind-harness-sentinel",
                    "namespace": external_namespace,
                    "labels": {"app": "kind-harness-sentinel"},
                },
                "spec": {
                    "replicas": 1,
                    "selector": {"matchLabels": {"app": "kind-harness-sentinel"}},
                    "template": {
                        "metadata": {"labels": {"app": "kind-harness-sentinel"}},
                        "spec": {
                            "containers": [
                                {
                                    "name": "sentinel",
                                    "image": SENTINEL_IMAGE,
                                    "command": ["sleep", "300"],
                                    "resources": {
                                        "requests": {"cpu": "5m", "memory": "8Mi"},
                                        "limits": {"cpu": "20m", "memory": "16Mi"},
                                    },
                                }
                            ]
                        },
                    },
                },
            },
        ],
        sort_keys=False,
    )
    run_argv(
        [kubectl, "--kubeconfig", str(harness_kubeconfig), "apply", "-f", "-"],
        timeout=60,
        input_text=manifest,
    )
    run_argv(
        [
            kubectl,
            "--kubeconfig",
            str(harness_kubeconfig),
            "wait",
            "--for=condition=Available",
            "deployment/kind-harness-target",
            "-n",
            namespace,
            "--timeout=120s",
        ],
        timeout=130,
    )
    run_argv(
        [
            kubectl,
            "--kubeconfig",
            str(harness_kubeconfig),
            "wait",
            "--for=condition=Available",
            "deployment/kind-harness-sentinel",
            "-n",
            external_namespace,
            "--timeout=120s",
        ],
        timeout=130,
    )
    pods = json.loads(
        run_argv(
            [
                kubectl,
                "--kubeconfig",
                str(harness_kubeconfig),
                "get",
                "pods",
                "-n",
                external_namespace,
                "-l",
                "app=kind-harness-sentinel",
                "-o",
                "json",
            ],
            timeout=30,
        ).stdout
    )
    items = pods.get("items", [])
    if not items:
        raise AssertionError("sentinel pod is missing")
    pod_ip = items[0].get("status", {}).get("podIP")
    if not isinstance(pod_ip, str) or not pod_ip:
        raise AssertionError("sentinel pod IP is missing")
    return pod_ip
