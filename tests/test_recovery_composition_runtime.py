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

from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from kimera.application.config.environment_profile import parse_environment_profile_schema
from kimera.container.environment.preflight import PreflightDenied
from kimera.container.environment.recovery_permissions import recovery_permission_reviews
from kimera.container.environment.runtime_composition import compose_recovery_runtime
from kimera.container.mutation.guarded_writer import GuardedMutationWriter
from kimera.domain.mutation import MutationDeniedError, MutationFamily
from tests.environment_guard.support import NAMESPACE, RUN_ID
from tests.test_cluster_state import FakeResourceApi
from tests.test_environment_composition_contracts import (
    plant_expired_run,
    selected_client,
    write_expired_profile,
)
from tests.test_runtime_composition import (
    FakeAuthenticationApi,
    FakeAuthorizationApi,
    FakeCoreApi,
)


class CompositeCoreApi:
    def __init__(self, lock_core: FakeCoreApi, inventory_core: FakeResourceApi) -> None:
        self._lock_core = lock_core
        self._inventory_core = inventory_core

    def __getattr__(self, method: str) -> Any:
        lock_methods = {
            "create_namespaced_config_map",
            "read_namespaced_config_map",
            "replace_namespaced_config_map",
        }
        if method in lock_methods or method == "read_namespace":
            return getattr(self._lock_core, method)
        return getattr(self._inventory_core, method)


class DenyDeploymentUpdateAuthorization(FakeAuthorizationApi):
    def create_self_subject_access_review(self, review: Any) -> Any:
        attributes = review.spec.resource_attributes
        allowed = not (attributes.resource == "deployments" and attributes.verb == "update")
        return SimpleNamespace(status=SimpleNamespace(allowed=allowed))


def outcome_for_measurement(name: str) -> str:
    if name == "application-health":
        return "status_2xx"
    if name == "kubernetes-api-control":
        return "open"
    return "closed"


def test_recovery_permissions_match_scans_and_enabled_typed_replacements() -> None:
    scan_only = recovery_permission_reviews(NAMESPACE, frozenset())
    scan_verbs = {(review.resource, review.verb) for review in scan_only}

    assert ("pods", "list") in scan_verbs
    assert ("configmaps", "list") in scan_verbs
    assert not any(review.verb == "update" for review in scan_only)

    enabled = recovery_permission_reviews(
        NAMESPACE,
        frozenset(
            {
                MutationFamily.MUTATE_DEPLOYMENT,
                MutationFamily.MUTATE_NAMESPACE,
            }
        ),
    )
    updates = {
        (review.resource, review.namespace, review.name)
        for review in enabled
        if review.verb == "update"
    }
    assert ("deployments", NAMESPACE, None) in updates
    assert ("namespaces", None, NAMESPACE) in updates


def test_recovery_denies_when_typed_replacement_permission_is_missing(
    tmp_path: Path,
) -> None:
    profile_path, digest = write_expired_profile(tmp_path)
    profile = parse_environment_profile_schema(profile_path)
    lock_core = FakeCoreApi()
    plant_expired_run(tmp_path, lock_core, digest)
    kubernetes_client = selected_client(lock_core, profile)

    with pytest.raises(PreflightDenied, match="permission is denied"):
        compose_recovery_runtime(
            profile_path=profile_path,
            profile=profile,
            kubernetes_client=kubernetes_client,
            authentication_api=FakeAuthenticationApi(),
            authorization_api=DenyDeploymentUpdateAuthorization(),
            clock=lambda: datetime(2026, 12, 1, tzinfo=UTC),
            selected_context_exists=True,
        )

    assert len(lock_core.configmaps) == 1


def test_recovery_executes_the_fixed_matrix_through_guarded_writer_ports(
    tmp_path: Path,
) -> None:
    profile_path, digest = write_expired_profile(tmp_path)
    profile = parse_environment_profile_schema(profile_path)
    lock_core = FakeCoreApi()
    plant_expired_run(tmp_path, lock_core, digest)
    inventory_core = FakeResourceApi()
    kubernetes_client = selected_client(lock_core, profile)
    kubernetes_client.v1 = CompositeCoreApi(lock_core, inventory_core)
    kubernetes_client.apps_v1 = FakeResourceApi()
    kubernetes_client.networking_v1 = FakeResourceApi()
    kubernetes_client.rbac_v1 = FakeResourceApi()
    constructions: list[dict[str, Any]] = []
    executed_matrices: list[Any] = []

    def factory(**kwargs: Any) -> Any:
        constructions.append(kwargs)

        class Executor:
            def execute(self, matrix: Any) -> dict[str, dict[str, str]]:
                executed_matrices.append(matrix)
                return {
                    measurement.name: {
                        "protocol": measurement.protocol.value,
                        "outcome": outcome_for_measurement(measurement.name),
                    }
                    for measurement in matrix.measurements
                }

        return Executor()

    runtime = compose_recovery_runtime(
        profile_path=profile_path,
        profile=profile,
        kubernetes_client=kubernetes_client,
        authentication_api=FakeAuthenticationApi(),
        authorization_api=FakeAuthorizationApi(),
        clock=lambda: datetime(2026, 12, 1, tzinfo=UTC),
        selected_context_exists=True,
        measurement_executor_factory=factory,
    )

    result = runtime.recover()

    assert result.run_id == RUN_ID
    assert len(constructions) == 1, result.failed_checks
    construction = constructions[0]
    assert isinstance(construction["writer"], GuardedMutationWriter)
    assert construction["kubernetes_client"] is kubernetes_client
    assert construction["namespace"] == NAMESPACE
    assert construction["run_id"] == RUN_ID
    assert construction["probe_ready_deadline_seconds"] == profile.convergence_deadline_seconds
    assert executed_matrices == [profile.measurement_matrix]
    with pytest.raises(MutationDeniedError, match="only guard infrastructure"):
        construction["writer"].begin_operation("mutate_network_policy", [])
