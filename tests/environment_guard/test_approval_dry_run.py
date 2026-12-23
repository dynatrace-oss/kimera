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
from pathlib import Path
from typing import Any

import pytest

from kimera.application.config.environment_profile import load_environment_profile
from kimera.container.environment.server_dry_run_composition import (
    compose_server_dry_run_authorizer,
)
from kimera.domain.environment import SessionDeniedError
from tests.environment_guard.approval_support import (
    APPROVAL_NOW,
    approval_payload,
    compose_runtime,
    generate_approval_key,
    plant_plain_lock,
    selected_client,
    sign_payload,
    tampered_budget_artifact,
    write_approval_profile,
    write_artifact,
    write_plain_profile,
)
from tests.environment_guard.test_run_lock import plant_state_fixture
from tests.test_runtime_composition import (
    FakeAuthenticationApi,
    FakeAuthorizationApi,
    FakeCoreApi,
)


def _compose_authorizer(
    profile_path: Path,
    core: FakeCoreApi,
    *,
    approval_path: Path | None = None,
) -> Any:
    profile = load_environment_profile(profile_path, admission="experiment")
    return compose_server_dry_run_authorizer(
        profile=profile,
        kubernetes_client=selected_client(core, profile),
        authentication_api=FakeAuthenticationApi(),
        authorization_api=FakeAuthorizationApi(),
        tenant_binding=lambda: True,
        clock=lambda: APPROVAL_NOW,
        selected_context_exists=True,
        approval_path=approval_path,
    )


def _profile_and_artifact(tmp_path: Path) -> tuple[Any, Path, Path]:
    key = generate_approval_key()
    profile_path = write_approval_profile(tmp_path, [key])
    artifact_path = write_artifact(
        tmp_path / "approval.jws",
        approval_payload(profile_path),
        key,
    )
    return key, profile_path, artifact_path


def test_lock_free_dry_run_verifies_without_consuming(tmp_path: Path) -> None:
    _key, profile_path, artifact_path = _profile_and_artifact(tmp_path)
    core = FakeCoreApi()
    authorizer = _compose_authorizer(profile_path, core, approval_path=artifact_path)

    decision = authorizer()

    assert decision.allowed is True
    assert decision.opens_run is False
    assert decision.joins_run is False
    assert decision.writes_journal_operation is False
    assert decision.consumes_budget is False
    assert core.configmaps == {}
    assert list((tmp_path / "state").iterdir()) == []


def test_dry_run_after_verification_leaves_artifact_usable(tmp_path: Path) -> None:
    _key, profile_path, artifact_path = _profile_and_artifact(tmp_path)
    core = FakeCoreApi()
    authorizer = _compose_authorizer(profile_path, core, approval_path=artifact_path)
    assert authorizer().allowed is True

    runtime, _events = compose_runtime(profile_path, core, approval_path=artifact_path)

    assert runtime.admission_outcome == "opened"


def test_lock_free_dry_run_with_invalid_artifact_is_denied(tmp_path: Path) -> None:
    key, profile_path, _valid = _profile_and_artifact(tmp_path)
    tampered = tampered_budget_artifact(sign_payload(approval_payload(profile_path), key))
    artifact_path = write_artifact(tmp_path / "tampered.jws", {}, key, artifact=tampered)
    core = FakeCoreApi()
    authorizer = _compose_authorizer(profile_path, core, approval_path=artifact_path)

    with pytest.raises(SessionDeniedError, match="signature"):
        authorizer()

    assert core.configmaps == {}
    assert list((tmp_path / "state").iterdir()) == []


def test_dry_run_under_an_open_run_skips_artifact_evaluation(tmp_path: Path) -> None:
    _key, profile_path, artifact_path = _profile_and_artifact(tmp_path)
    core = FakeCoreApi()
    first, _events = compose_runtime(profile_path, core, approval_path=artifact_path)
    artifact_path.unlink()
    authorizer = _compose_authorizer(profile_path, core)

    decision = authorizer()

    assert first.admission_outcome == "opened"
    assert decision.allowed is True
    assert decision.joins_run is False
    assert len(core.configmaps) == 1


def test_malformed_ledger_does_not_regress_approval_free_dry_run(tmp_path: Path) -> None:
    profile_path = write_plain_profile(tmp_path)
    digest = hashlib.sha256(profile_path.read_bytes()).hexdigest()
    core = FakeCoreApi()
    plant_plain_lock(core, digest)
    environment_dir = plant_state_fixture(tmp_path / "state", "active_run", digest)
    (environment_dir / "approvals.json").write_text("{not-json", encoding="utf-8")
    authorizer = _compose_authorizer(profile_path, core)

    decision = authorizer()

    assert decision.allowed is True
