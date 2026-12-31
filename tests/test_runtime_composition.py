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
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import UUID

import pytest
from kubernetes.client.rest import ApiException

from kimera.container.environment.runtime_composition import (
    CompositionDeniedError,
    compose_guarded_runtime,
)
from kimera.container.environment.state_store import StateStore
from tests.environment_guard.support import (
    CLUSTER_UID,
    CONTEXT,
    NAMESPACE,
    NAMESPACE_UID,
    USERNAME,
    valid_profile_data,
    write_yaml,
)

RUN_ID = UUID("00000000-0000-0000-0000-000000000010")
OTHER_RUN_ID = UUID("00000000-0000-0000-0000-000000000099")


class FakeCoreApi:
    def __init__(self) -> None:
        self.configmaps: dict[tuple[str, str], Any] = {}

    def read_namespace(self, name: str) -> Any:
        uid = CLUSTER_UID if name == "kube-system" else NAMESPACE_UID
        return SimpleNamespace(metadata=SimpleNamespace(name=name, uid=uid))

    def create_namespaced_config_map(self, namespace: str, body: Any) -> Any:
        key = (namespace, body.metadata.name)
        if key in self.configmaps:
            raise ApiException(status=409, reason="Conflict")
        stored = deepcopy(body)
        stored.metadata.resource_version = "1"
        self.configmaps[key] = stored
        return deepcopy(stored)

    def read_namespaced_config_map(self, name: str, namespace: str) -> Any:
        key = (namespace, name)
        if key not in self.configmaps:
            raise ApiException(status=404, reason="Not Found")
        return deepcopy(self.configmaps[key])

    def replace_namespaced_config_map(self, name: str, namespace: str, body: Any) -> Any:
        key = (namespace, name)
        current = self.configmaps.get(key)
        if current is None or current.metadata.resource_version != body.metadata.resource_version:
            raise ApiException(status=409, reason="Conflict")
        stored = deepcopy(body)
        stored.metadata.resource_version = str(int(body.metadata.resource_version) + 1)
        self.configmaps[key] = stored
        return deepcopy(stored)

    def delete_namespaced_config_map(
        self, name: str, namespace: str, body: Any | None = None
    ) -> None:
        key = (namespace, name)
        if key not in self.configmaps:
            raise ApiException(status=404, reason="Not Found")
        preconditions = getattr(body, "preconditions", None)
        expected_version = getattr(preconditions, "resource_version", None)
        if (
            expected_version is not None
            and self.configmaps[key].metadata.resource_version != expected_version
        ):
            raise ApiException(status=409, reason="Conflict")
        del self.configmaps[key]


class FakeKubernetesClient:
    def __init__(self, core: FakeCoreApi) -> None:
        self.v1 = core


class FakeAuthenticationApi:
    def create_self_subject_review(self, review: Any) -> Any:
        del review
        return SimpleNamespace(
            status=SimpleNamespace(
                user_info=SimpleNamespace(
                    username=USERNAME,
                    groups=["example-operators"],
                    extra={"example.com/principal": ["example-principal"]},
                )
            )
        )


class FakeAuthorizationApi:
    def create_self_subject_access_review(self, review: Any) -> Any:
        del review
        return SimpleNamespace(status=SimpleNamespace(allowed=True))


def write_profile(tmp_path: Path) -> Path:
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    data = valid_profile_data(state_dir)
    valid_until = datetime.now(UTC) + timedelta(hours=1)
    data["valid_until"] = valid_until.isoformat().replace("+00:00", "Z")
    return write_yaml(tmp_path / "environment.yaml", data)


def inventory(events: list[str]) -> dict[str, Any]:
    events.append("inventory")
    return {
        "namespace": {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": NAMESPACE,
                "uid": NAMESPACE_UID,
                "resourceVersion": "1",
                "labels": {},
            },
        },
        "deployments": [],
        "network_policies": [],
        "service_accounts": [],
        "roles": [],
        "role_bindings": [],
    }


def outcomes_for(profile_path: Path, *, unknown: bool = False) -> dict[str, dict[str, str]]:
    from kimera.application.config.environment_profile import load_environment_profile

    profile = load_environment_profile(profile_path, admission="experiment")
    outcomes: dict[str, dict[str, str]] = {}
    for measurement in profile.measurement_matrix.measurements:
        if measurement.protocol.value == "http":
            outcome = "status_2xx"
        elif measurement.name == "kubernetes-api-control":
            outcome = "open"
        else:
            outcome = "closed"
        if unknown and measurement.name == "cloud-metadata-control":
            outcome = "unknown"
        outcomes[measurement.name] = {
            "protocol": measurement.protocol.value,
            "outcome": outcome,
        }
    return outcomes


def measurement_factory(
    events: list[str], profile_path: Path, *, unknown: bool = False
) -> tuple[Any, list[dict[str, Any]]]:
    constructions: list[dict[str, Any]] = []

    def factory(**kwargs: Any) -> Any:
        constructions.append(kwargs)

        def execute(matrix: Any) -> dict[str, dict[str, str]]:
            del matrix
            events.append("measurement")
            return outcomes_for(profile_path, unknown=unknown)

        return SimpleNamespace(execute=execute)

    return factory, constructions


def compose(
    profile_path: Path,
    core: FakeCoreApi,
    events: list[str],
    *,
    unknown: bool = False,
    run_id: UUID = RUN_ID,
    inventory_reader: Any | None = None,
    client_kwargs: list[dict[str, Any]] | None = None,
) -> Any:
    kubernetes_client = FakeKubernetesClient(core)
    factory, _ = measurement_factory(events, profile_path, unknown=unknown)

    def client_factory(**kwargs: Any) -> FakeKubernetesClient:
        if client_kwargs is not None:
            client_kwargs.append(kwargs)
        return kubernetes_client

    return compose_guarded_runtime(
        profile_path,
        client_factory=client_factory,
        tenant_binding=lambda: True,
        authentication_api=FakeAuthenticationApi(),
        authorization_api=FakeAuthorizationApi(),
        inventory_reader=inventory_reader or (lambda: inventory(events)),
        measurement_executor_factory=factory,
        run_id_factory=lambda: run_id,
        selected_context_exists=True,
    )


def environment_dir(profile_path: Path) -> Path:
    from kimera.application.config.environment_profile import load_environment_profile

    profile = load_environment_profile(profile_path, admission="experiment")
    return StateStore(profile.state_dir).environment_dir(CLUSTER_UID, NAMESPACE_UID)


def test_first_run_captures_baseline_before_measurement_and_persists_evidence(
    tmp_path: Path,
) -> None:
    profile_path = write_profile(tmp_path)
    events: list[str] = []
    client_kwargs: list[dict[str, Any]] = []

    runtime = compose(profile_path, FakeCoreApi(), events, client_kwargs=client_kwargs)

    assert runtime.admission_outcome == "opened"
    assert events == ["inventory", "measurement"]
    assert client_kwargs[0]["kubeconfig_path"].endswith("example-kubeconfig")
    assert client_kwargs[0]["context"] == CONTEXT
    document = json.loads((environment_dir(profile_path) / "baseline.json").read_text())
    assert document["run_id"] == str(RUN_ID)
    assert len(document["objects"]) == 1
    assert set(document["measurements"]) == set(runtime.baseline_measurements)


def test_joined_run_reuses_durable_baseline_without_recapture_or_remeasurement(
    tmp_path: Path,
) -> None:
    profile_path = write_profile(tmp_path)
    core = FakeCoreApi()
    first_events: list[str] = []
    compose(profile_path, core, first_events)
    second_events: list[str] = []

    def forbidden_inventory() -> dict[str, Any]:
        raise AssertionError("joined run recaptured the baseline")

    second = compose(
        profile_path,
        core,
        second_events,
        run_id=OTHER_RUN_ID,
        inventory_reader=forbidden_inventory,
    )

    assert second.admission_outcome == "joined"
    assert second_events == []
    assert second.session.run_id == RUN_ID
    assert second.baseline_measurements


def test_unknown_baseline_measurement_denies_before_durable_evidence_is_written(
    tmp_path: Path,
) -> None:
    profile_path = write_profile(tmp_path)
    events: list[str] = []

    with pytest.raises(CompositionDeniedError, match="measurement evidence is unknown"):
        compose(profile_path, FakeCoreApi(), events, unknown=True)

    assert events == ["inventory", "measurement"]
    document = json.loads((environment_dir(profile_path) / "baseline.json").read_text())
    assert document["measurements"] == {}
    assert document["objects"] == []


def test_joined_run_denies_unknown_durable_measurement_evidence(tmp_path: Path) -> None:
    profile_path = write_profile(tmp_path)
    core = FakeCoreApi()
    compose(profile_path, core, [])
    baseline_path = environment_dir(profile_path) / "baseline.json"
    document = json.loads(baseline_path.read_text())
    document["measurements"]["cloud-metadata-control"]["outcome"] = "unknown"
    baseline_path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")

    with pytest.raises(CompositionDeniedError, match="missing or unknown"):
        compose(profile_path, core, [], run_id=OTHER_RUN_ID)


def test_trusted_profile_object_and_explicit_client_are_the_single_authority(
    tmp_path: Path,
) -> None:
    from kimera.application.config.environment_profile import load_environment_profile

    profile_path = write_profile(tmp_path)
    profile = load_environment_profile(profile_path, admission="experiment")
    measurement_outcomes = outcomes_for(profile_path)
    profile_path.unlink()
    core = FakeCoreApi()
    kubernetes_client = FakeKubernetesClient(core)
    kubernetes_client.namespace = NAMESPACE
    kubernetes_client.kubeconfig_path = str(tmp_path / "state" / "example-kubeconfig")
    kubernetes_client.context = CONTEXT
    kubernetes_client.force_in_cluster = False

    def forbidden_client_factory(**kwargs: Any) -> Any:
        raise AssertionError(f"explicit client was not used: {kwargs}")

    def static_measurement_factory(**kwargs: Any) -> Any:
        del kwargs
        return SimpleNamespace(execute=lambda _matrix: measurement_outcomes)

    runtime = compose_guarded_runtime(
        None,
        profile=profile,
        kubernetes_client=kubernetes_client,
        client_factory=forbidden_client_factory,
        tenant_binding=lambda: True,
        authentication_api=FakeAuthenticationApi(),
        authorization_api=FakeAuthorizationApi(),
        inventory_reader=lambda: inventory([]),
        measurement_executor_factory=static_measurement_factory,
        run_id_factory=lambda: RUN_ID,
        selected_context_exists=True,
    )

    assert runtime.kubernetes_client is kubernetes_client
    assert runtime.session.profile_digest == profile.digest


def test_explicit_client_with_wrong_credential_selection_is_denied(tmp_path: Path) -> None:
    from kimera.application.config.environment_profile import load_environment_profile

    profile_path = write_profile(tmp_path)
    profile = load_environment_profile(profile_path, admission="experiment")
    kubernetes_client = FakeKubernetesClient(FakeCoreApi())
    kubernetes_client.namespace = NAMESPACE
    kubernetes_client.kubeconfig_path = str(tmp_path / "state" / "example-kubeconfig")
    kubernetes_client.context = "wrong-context"
    kubernetes_client.force_in_cluster = False

    with pytest.raises(ValueError, match="credential selection"):
        compose_guarded_runtime(
            None,
            profile=profile,
            kubernetes_client=kubernetes_client,
            selected_context_exists=True,
        )
