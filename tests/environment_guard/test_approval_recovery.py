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

from tests.environment_guard.approval_support import (
    approval_payload,
    artifact_digest,
    generate_approval_key,
    plant_approval_state_fixture,
    write_approval_profile,
    write_artifact,
)
from tests.environment_guard.support import NAMESPACE, RUN_ID, USERNAME, load_contract_module
from tests.environment_guard.test_measurements import post_cleanup_measurement_outcomes
from tests.environment_guard.test_recovery_admission import plant_netpol_residue
from tests.environment_guard.test_run_lock import (
    DEADLINE_EXPIRY,
    NOW,
    VALID_UNTIL,
    FakeCluster,
    make_lock_store,
)

ARTIFACT_MODULE = "kimera.container.environment.approval"
SESSION_MODULE = "kimera.container.environment.session"
RECOVERY_MODULE = "kimera.container.environment.recovery"


def _approval_run(tmp_path: Path) -> tuple[Path, Path, FakeCluster, Any]:
    key = generate_approval_key()
    profile_path = write_approval_profile(tmp_path, [key])
    artifact_path = write_artifact(
        tmp_path / "approval.jws",
        approval_payload(profile_path),
        key,
    )
    digest = artifact_digest(artifact_path)
    profile_digest = hashlib.sha256(profile_path.read_bytes()).hexdigest()
    state_root = tmp_path / "state"
    plant_approval_state_fixture(
        state_root,
        profile_digest,
        artifact_digest_value=digest,
        key_fingerprint=key.fingerprint,
    )
    cluster = FakeCluster()
    store = make_lock_store(cluster)
    acquisition = store.acquire(
        run_id=RUN_ID,
        profile_digest=profile_digest,
        deadline_expiry=DEADLINE_EXPIRY,
        approval_digest=digest,
    )
    assert acquisition.created is True
    return profile_path, artifact_path, cluster, store


def _forbid_approval_evaluation(monkeypatch: pytest.MonkeyPatch) -> None:
    artifact_module = load_contract_module(ARTIFACT_MODULE)

    def forbidden(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("recovery evaluated approval state")

    monkeypatch.setattr(
        artifact_module,
        "verify_approval_artifact",
        forbidden,
        raising=False,
    )


def test_recovery_proceeds_without_the_artifact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _profile_path, artifact_path, cluster, store = _approval_run(tmp_path)
    artifact_path.unlink()
    _forbid_approval_evaluation(monkeypatch)
    session = load_contract_module(SESSION_MODULE)
    recovery = load_contract_module(RECOVERY_MODULE)
    state_root = tmp_path / "state"
    plant_netpol_residue(cluster)

    admission = session.admit_recovery(
        lock_store=store,
        state_root=state_root,
        profile_digest=store.read().profile_digest,
        username=USERNAME,
        now=NOW,
        profile_valid_until=VALID_UNTIL,
        check_tenant_binding=lambda: False,
    )
    assert admission.outcome == "admitted"

    result = recovery.recover_run(
        lock_store=store,
        state_root=state_root,
        cluster=cluster,
        now=NOW,
        post_cleanup_measurement_runner=post_cleanup_measurement_outcomes,
    )

    assert result.closed is True
    assert store.read() is None


def test_artifact_cannot_relax_recovery_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _profile_path, artifact_path, cluster, store = _approval_run(tmp_path)
    _forbid_approval_evaluation(monkeypatch)
    recovery = load_contract_module(RECOVERY_MODULE)
    state_root = tmp_path / "state"
    plant_netpol_residue(cluster)
    cluster.plant_object(
        api_version="networking.k8s.io/v1",
        kind="NetworkPolicy",
        namespace=NAMESPACE,
        name="external-drift-netpol",
        uid="00000000-0000-0000-0000-000000000040",
    )

    result = recovery.recover_run(
        lock_store=store,
        state_root=state_root,
        cluster=cluster,
        now=NOW,
        post_cleanup_measurement_runner=post_cleanup_measurement_outcomes,
    )

    assert artifact_path.exists()
    assert result.closed is False
    assert store.read() is not None


def test_manual_recovery_completion_ignores_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _profile_path, artifact_path, cluster, store = _approval_run(tmp_path)
    artifact_path.unlink()
    _forbid_approval_evaluation(monkeypatch)
    recovery = load_contract_module(RECOVERY_MODULE)
    state_root = tmp_path / "state"
    environment_dir = next(state_root.iterdir())
    (environment_dir / "run.json").unlink()
    lock = store.read()
    store.compare_and_swap(lock.resource_version, phase="recovery-required")

    result = recovery.complete_manual_recovery(
        lock_store=store,
        state_root=state_root,
        cluster=cluster,
        now=NOW,
        acknowledge=True,
    )

    assert result.closed is True
    assert result.local_state_consistent is False
    assert store.read() is None
