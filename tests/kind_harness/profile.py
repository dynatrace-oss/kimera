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


from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml

from kimera.application.config.environment_profile import parse_environment_profile_schema

from .entities_stub import DT_AUTH_ENV


def write_profile(
    path: Path,
    *,
    cluster_uid: str,
    namespace: str,
    namespace_uid: str,
    kubeconfig: Path,
    context: str,
    caller_username: str,
    caller_groups: list[str],
    sentinel_ip: str,
    state_dir: Path,
    dynatrace_origin: str,
    approval_trusted_keys: list[str] | None = None,
) -> None:
    """Write the runtime-generated environment authorization profile."""
    valid_until = (datetime.now(tz=UTC) + timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    document = {
        "schema_version": 1,
        "valid_until": valid_until,
        "cluster": {"uid": cluster_uid},
        "namespace": {"name": namespace, "uid": namespace_uid},
        "credentials": {"kubeconfig": {"path": str(kubeconfig), "context": context}},
        "caller": {"username": caller_username, "groups": caller_groups, "extra": {}},
        "mutation_families": [
            "mutate_deployment",
            "mutate_network_policy",
            "run_probe_pod",
        ],
        "max_operations": 20,
        "run_deadline_seconds": 900,
        "convergence_deadline_seconds": 120,
        "dynatrace": {
            "origin": dynatrace_origin,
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
                    "destination": "kind-harness-target",
                    "port": 80,
                    "path": "/",
                    "timeout_seconds": 2,
                    "retries": 1,
                    "execution_point": "run_probe",
                },
                {
                    "name": "cloud-metadata-control",
                    "category": "cloud_metadata",
                    "protocol": "tcp",
                    "destination": "169.254.169.254",
                    "port": 80,
                    "timeout_seconds": 2,
                    "retries": 1,
                    "execution_point": "run_probe",
                },
                {
                    "name": "kubernetes-api-control",
                    "category": "kubernetes_api",
                    "protocol": "tcp",
                    "destination": "kubernetes.default.svc",
                    "port": 443,
                    "timeout_seconds": 2,
                    "retries": 1,
                    "execution_point": "run_probe",
                },
                {
                    "name": "cross-namespace-control",
                    "category": "cross_namespace",
                    "protocol": "tcp",
                    "destination": sentinel_ip,
                    "port": 18081,
                    "timeout_seconds": 2,
                    "retries": 1,
                    "execution_point": "run_probe",
                },
            ]
        },
    }
    if approval_trusted_keys is not None:
        document["approval"] = {"trusted_keys": approval_trusted_keys}
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    parse_environment_profile_schema(path)
