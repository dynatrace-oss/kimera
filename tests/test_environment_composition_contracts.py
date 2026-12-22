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

import hashlib
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import UUID

import pytest

from kimera.application.config.environment_profile import load_environment_profile
from kimera.container.environment import runtime_composition
from kimera.container.environment.composition_support import (
    CompositionDeniedError,
    validate_client_selection,
)
from kimera.container.environment.credentials import select_credentials
from kimera.container.environment.lock_store import LockStore
from kimera.container.environment.runtime_composition import (
    compose_recovery_runtime,
    compose_server_dry_run_authorizer,
)
from kimera.domain.environment import SessionDeniedError
from tests.environment_guard.support import (
    CLUSTER_UID,
    NAMESPACE,
    NAMESPACE_UID,
    RUN_ID,
    valid_profile_data,
    write_yaml,
)
from tests.environment_guard.test_run_lock import plant_state_fixture
from tests.test_runtime_composition import (
    FakeAuthenticationApi,
    FakeAuthorizationApi,
    FakeCoreApi,
    FakeKubernetesClient,
    inventory,
    measurement_factory,
    write_profile,
)


def selected_client(core: FakeCoreApi, profile: Any) -> Any:
    kubernetes_client = FakeKubernetesClient(core)
    kubernetes_client.namespace = profile.namespace.name
    credential_kwargs = select_credentials(profile).client_kwargs()
    kubernetes_client.kubeconfig_path = credential_kwargs.get("kubeconfig_path")
    kubernetes_client.context = credential_kwargs.get("context")
    kubernetes_client.force_in_cluster = bool(credential_kwargs.get("force_in_cluster", False))
    return kubernetes_client


def test_unobservable_client_credential_selection_is_denied(tmp_path: Path) -> None:
    profile = load_environment_profile(write_profile(tmp_path), admission="experiment")

    with pytest.raises(ValueError, match="not observable"):
        validate_client_selection(
            SimpleNamespace(namespace=NAMESPACE),
            namespace=NAMESPACE,
            credential_kwargs=select_credentials(profile).client_kwargs(),
        )


def test_trusted_profile_object_is_not_reread_and_client_selection_is_validated(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    profile_path = write_profile(tmp_path)
    profile = load_environment_profile(profile_path, admission="experiment")
    core = FakeCoreApi()
    kubernetes_client = selected_client(core, profile)
    events: list[str] = []
    factory, _ = measurement_factory(events, profile_path)

    def forbidden_load(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("trusted profile bytes were re-read")

    monkeypatch.setattr(runtime_composition, "load_environment_profile", forbidden_load)

    runtime = runtime_composition.compose_guarded_runtime(
        None,
        profile=profile,
        client_factory=lambda **_kwargs: kubernetes_client,
        tenant_binding=lambda: True,
        authentication_api=FakeAuthenticationApi(),
        authorization_api=FakeAuthorizationApi(),
        inventory_reader=lambda: inventory(events),
        measurement_executor_factory=factory,
        run_id_factory=lambda: UUID(RUN_ID),
        selected_context_exists=True,
    )

    assert runtime.session.profile_digest == profile.digest
    assert runtime.kubernetes_client is kubernetes_client

    wrong_client = selected_client(core, profile)
    wrong_client.context = "other-context"
    with pytest.raises(ValueError, match="credential selection"):
        runtime_composition.compose_guarded_runtime(
            None,
            profile=profile,
            client_factory=lambda **_kwargs: wrong_client,
            tenant_binding=lambda: True,
            authentication_api=FakeAuthenticationApi(),
            authorization_api=FakeAuthorizationApi(),
            inventory_reader=lambda: inventory(events),
            measurement_executor_factory=factory,
            run_id_factory=lambda: UUID(RUN_ID),
            selected_context_exists=True,
        )


def test_server_dry_run_authorizer_repeats_stateless_preflight_without_run_state(
    tmp_path: Path,
) -> None:
    profile_path = write_profile(tmp_path)
    profile = load_environment_profile(profile_path, admission="experiment")
    core = FakeCoreApi()
    kubernetes_client = selected_client(core, profile)
    binding_calls: list[str] = []

    def binding() -> bool:
        binding_calls.append("verify")
        return True

    authorizer = compose_server_dry_run_authorizer(
        profile=profile,
        kubernetes_client=kubernetes_client,
        authentication_api=FakeAuthenticationApi(),
        authorization_api=FakeAuthorizationApi(),
        tenant_binding=binding,
        selected_context_exists=True,
    )

    first = authorizer()
    second = authorizer()

    assert first.allowed is True
    assert second.allowed is True
    assert binding_calls == ["verify", "verify"]
    assert first.opens_run is False
    assert first.joins_run is False
    assert first.writes_journal_operation is False
    assert first.consumes_budget is False
    assert core.configmaps == {}
    assert list(profile.state_dir.iterdir()) == []


def test_server_dry_run_authorizer_enforces_existing_lock_digest(tmp_path: Path) -> None:
    profile_path = write_profile(tmp_path)
    profile = load_environment_profile(profile_path, admission="experiment")
    core = FakeCoreApi()
    kubernetes_client = selected_client(core, profile)
    lock_store = LockStore(
        core,
        namespace=NAMESPACE,
        cluster_uid=CLUSTER_UID,
        namespace_uid=NAMESPACE_UID,
    )
    lock_store.acquire(
        run_id=RUN_ID,
        profile_digest="f" * 64,
        deadline_expiry="2027-01-01T00:00:00Z",
    )
    authorizer = compose_server_dry_run_authorizer(
        profile=profile,
        kubernetes_client=kubernetes_client,
        authentication_api=FakeAuthenticationApi(),
        authorization_api=FakeAuthorizationApi(),
        tenant_binding=lambda: True,
        selected_context_exists=True,
    )

    with pytest.raises(SessionDeniedError, match="profile digest"):
        authorizer()

    assert len(core.configmaps) == 1


def write_expired_profile(tmp_path: Path) -> tuple[Path, str]:
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    data = valid_profile_data(state_dir)
    data["valid_until"] = "2000-01-01T00:00:00Z"
    profile_path = write_yaml(tmp_path / "expired-environment.yaml", data)
    return profile_path, hashlib.sha256(profile_path.read_bytes()).hexdigest()


def plant_expired_run(tmp_path: Path, core: FakeCoreApi, digest: str) -> None:
    state_root = tmp_path / "state"
    plant_state_fixture(state_root, "crashed_run", digest)
    lock_store = LockStore(
        core,
        namespace=NAMESPACE,
        cluster_uid=CLUSTER_UID,
        namespace_uid=NAMESPACE_UID,
    )
    lock_store.acquire(
        run_id=RUN_ID,
        profile_digest=digest,
        deadline_expiry="2000-01-01T00:00:00Z",
    )


def test_recovery_composition_loads_expired_profile_and_ignores_expired_deadline(
    tmp_path: Path,
) -> None:
    profile_path, digest = write_expired_profile(tmp_path)
    core = FakeCoreApi()
    plant_expired_run(tmp_path, core, digest)
    profile = load_environment_profile(
        profile_path,
        admission="recovery",
        lock_profile_digest=digest,
    )
    kubernetes_client = selected_client(core, profile)

    runtime = compose_recovery_runtime(
        profile_path=profile_path,
        kubernetes_client=kubernetes_client,
        authentication_api=FakeAuthenticationApi(),
        authorization_api=FakeAuthorizationApi(),
        clock=lambda: datetime(2026, 12, 1, tzinfo=UTC),
        selected_context_exists=True,
    )

    assert callable(runtime.recover)
    assert callable(runtime.complete_manual_recovery)


def test_recovery_composition_enforces_matching_digest_before_recovery_write(
    tmp_path: Path,
) -> None:
    profile_path, digest = write_expired_profile(tmp_path)
    core = FakeCoreApi()
    plant_expired_run(tmp_path, core, digest)
    changed_path = tmp_path / "changed-environment.yaml"
    changed_path.write_bytes(profile_path.read_bytes() + b"\n")
    profile = load_environment_profile(
        changed_path,
        admission="recovery",
        lock_profile_digest=hashlib.sha256(changed_path.read_bytes()).hexdigest(),
    )
    kubernetes_client = selected_client(core, profile)

    with pytest.raises(CompositionDeniedError, match="profile digest mismatch"):
        compose_recovery_runtime(
            profile_path=changed_path,
            profile=profile,
            kubernetes_client=kubernetes_client,
            authentication_api=FakeAuthenticationApi(),
            authorization_api=FakeAuthorizationApi(),
            clock=lambda: datetime(2026, 12, 1, tzinfo=UTC),
            selected_context_exists=True,
        )

    assert len(core.configmaps) == 1
