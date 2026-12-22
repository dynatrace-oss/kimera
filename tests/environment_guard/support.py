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

import importlib
from pathlib import Path
from typing import Any

import yaml

CLUSTER_UID = "00000000-0000-0000-0000-000000000001"
NAMESPACE_UID = "00000000-0000-0000-0000-000000000002"
CLUSTER_NAME = "example-cluster"
NAMESPACE = "example"
CONTEXT = "example-context"
USERNAME = "system:serviceaccount:example:example"
GROUP = "example-operators"
EXTRA_KEY = "example.com/principal"
EXTRA_VALUE = "example-principal"
TENANT_ORIGIN = "https://example.invalid"
DT_AUTH_ENV = "KIMERA_EXAMPLE_DT_TOKEN"
RUN_ID = "00000000-0000-0000-0000-000000000010"


def load_contract_module(module_name: str) -> Any:
    """Import a contract module while keeping the pre-implementation type gate green."""
    return importlib.import_module(module_name)


def valid_profile_data(state_dir: Path) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "valid_until": "2027-01-01T00:00:00Z",
        "cluster": {"uid": CLUSTER_UID},
        "namespace": {"name": NAMESPACE, "uid": NAMESPACE_UID},
        "credentials": {
            "kubeconfig": {"path": str(state_dir / "example-kubeconfig"), "context": CONTEXT},
        },
        "caller": {
            "username": USERNAME,
            "groups": [GROUP],
            "extra": {EXTRA_KEY: [EXTRA_VALUE]},
        },
        "mutation_families": [
            "mutate_deployment",
            "mutate_network_policy",
            "mutate_rbac",
            "mutate_namespace",
            "run_probe_pod",
        ],
        "max_operations": 10,
        "run_deadline_seconds": 900,
        "convergence_deadline_seconds": 60,
        "dynatrace": {
            "origin": TENANT_ORIGIN,
            "token_env": DT_AUTH_ENV,
            "max_entity_age_seconds": 300,
        },
        "state_dir": str(state_dir),
        "measurement_matrix": {
            "measurements": [
                {
                    "name": "application-health",
                    "category": "application",
                    "protocol": "http",
                    "destination": "example-service",
                    "port": 8080,
                    "path": "/healthz",
                    "timeout_seconds": 2,
                    "retries": 0,
                    "execution_point": "operator",
                },
                {
                    "name": "cloud-metadata-control",
                    "category": "cloud_metadata",
                    "protocol": "tcp",
                    "destination": "169.254.169.254",
                    "port": 80,
                    "timeout_seconds": 2,
                    "retries": 0,
                    "execution_point": "run_probe",
                },
                {
                    "name": "kubernetes-api-control",
                    "category": "kubernetes_api",
                    "protocol": "tcp",
                    "destination": "kubernetes.default.svc",
                    "port": 443,
                    "timeout_seconds": 2,
                    "retries": 0,
                    "execution_point": "run_probe",
                },
                {
                    "name": "cross-namespace-control",
                    "category": "cross_namespace",
                    "protocol": "tcp",
                    "destination": "example-service.other-namespace.svc",
                    "port": 8080,
                    "timeout_seconds": 2,
                    "retries": 0,
                    "execution_point": "run_probe",
                },
            ],
        },
    }


def write_yaml(path: Path, data: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def write_valid_profile(path: Path, state_dir: Path) -> Path:
    return write_yaml(path, valid_profile_data(state_dir))
