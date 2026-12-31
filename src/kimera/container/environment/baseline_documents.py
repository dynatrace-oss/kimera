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
from collections.abc import Callable
from pathlib import Path
from typing import Any

from kubernetes import client

from kimera.domain.environment import EnvironmentSession

from .baseline_capture import Baseline
from .measurements import determined_measurement_evidence
from .state_store import StateStore


class BaselineDocumentError(RuntimeError):
    """Durable baseline evidence is missing, malformed, or inconsistent."""


def read_namespace_inventory(kubernetes_client: Any, namespace: str) -> dict[str, Any]:
    """Read the exact production inventory required for baseline capture."""
    api_client = client.ApiClient()
    sanitize: Callable[[Any], Any] = api_client.sanitize_for_serialization

    def clean(value: Any) -> dict[str, Any]:
        converted = sanitize(value)
        if not isinstance(converted, dict):
            raise ValueError("inventory object is not JSON-shaped")
        return converted

    def collection(values: Any, api_version: str, kind: str) -> list[dict[str, Any]]:
        objects = []
        for value in getattr(values, "items", []):
            converted = clean(value)
            converted.setdefault("apiVersion", api_version)
            converted.setdefault("kind", kind)
            objects.append(converted)
        return objects

    return {
        "namespace": clean(kubernetes_client.v1.read_namespace(namespace)),
        "deployments": collection(
            kubernetes_client.apps_v1.list_namespaced_deployment(namespace),
            "apps/v1",
            "Deployment",
        ),
        "network_policies": collection(
            kubernetes_client.networking_v1.list_namespaced_network_policy(namespace),
            "networking.k8s.io/v1",
            "NetworkPolicy",
        ),
        "service_accounts": collection(
            kubernetes_client.v1.list_namespaced_service_account(namespace),
            "v1",
            "ServiceAccount",
        ),
        "roles": collection(
            kubernetes_client.rbac_v1.list_namespaced_role(namespace),
            "rbac.authorization.k8s.io/v1",
            "Role",
        ),
        "role_bindings": collection(
            kubernetes_client.rbac_v1.list_namespaced_role_binding(namespace),
            "rbac.authorization.k8s.io/v1",
            "RoleBinding",
        ),
    }


def write_baseline_document(
    state_store: StateStore,
    environment_dir: Path,
    baseline: Baseline,
    measurements: dict[str, dict[str, Any]],
    *,
    expected_identity: EnvironmentSession,
) -> None:
    """Atomically persist first-run object and fixed-matrix measurement evidence."""
    path = environment_dir / "baseline.json"
    try:
        document = json.loads(state_store.read_bytes(path).decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BaselineDocumentError("durable baseline state is unreadable") from exc
    if not isinstance(document, dict):
        raise BaselineDocumentError("durable baseline state is malformed")
    expected = {
        "run_id": str(expected_identity.run_id),
        "cluster_uid": expected_identity.identity.cluster_uid,
        "namespace_uid": expected_identity.identity.namespace_uid,
        "profile_digest": expected_identity.profile_digest,
    }
    if any(document.get(field) != value for field, value in expected.items()):
        raise BaselineDocumentError("durable baseline state does not match the admitted run")
    document["captured_at"] = baseline.captured_at
    document["objects"] = [snapshot.model_dump(mode="json") for snapshot in baseline.snapshots]
    document["measurements"] = measurements
    payload = json.dumps(document, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    state_store.write_bytes(path, payload)


def read_durable_measurements(
    state_store: StateStore, environment_dir: Path, expected_measurement_names: set[str]
) -> dict[str, dict[str, Any]]:
    """Read complete determined baseline measurements for a joined run."""
    try:
        document = json.loads(
            state_store.read_bytes(environment_dir / "baseline.json").decode("utf-8")
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BaselineDocumentError("durable baseline measurements are unreadable") from exc
    if not isinstance(document, dict) or not isinstance(document.get("objects"), list):
        raise BaselineDocumentError("durable baseline state is malformed")
    if not document["objects"] or not document.get("captured_at"):
        raise BaselineDocumentError("durable baseline capture is incomplete")
    measurements = determined_measurement_evidence(document.get("measurements"))
    if measurements is None or set(measurements) != expected_measurement_names:
        raise BaselineDocumentError("durable baseline measurements are missing or unknown")
    return measurements
