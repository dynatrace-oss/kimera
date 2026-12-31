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

from tests.environment_guard.support import NAMESPACE, RUN_ID, USERNAME, load_contract_module
from tests.environment_guard.test_measurements import post_cleanup_measurement_outcomes
from tests.environment_guard.test_run_lock import (
    NOW,
    RUN_ID_OTHER,
    VALID_UNTIL,
    FakeCluster,
    expected_lock_name,
    open_run_lock,
    plant_state_fixture,
    write_profile,
)

USERNAME_OTHER = "system:serviceaccount:example:other"


def admit(
    session_module: Any, store: Any, state_root: Path, digest: str, username: str = USERNAME
) -> Any:
    return session_module.admit_experiment(
        lock_store=store,
        state_root=state_root,
        profile_digest=digest,
        username=username,
        now=NOW,
        run_deadline_seconds=900,
        candidate_run_id=RUN_ID_OTHER,
        profile_valid_until=VALID_UNTIL,
    )


def test_compatible_later_invocation_joins_the_open_run(tmp_path: Path) -> None:
    session_module = load_contract_module("kimera.container.environment.session")
    _, digest = write_profile(tmp_path)
    cluster = FakeCluster()
    store = open_run_lock(cluster, digest)
    state_root = tmp_path / "state"
    plant_state_fixture(state_root, "active_run", digest)
    resource_version_before = store.read().resource_version

    result = admit(session_module, store, state_root, digest)

    assert result.outcome == "joined"
    assert result.run_id == RUN_ID
    assert cluster.config_map_count(NAMESPACE) == 1
    assert store.read().resource_version == resource_version_before

    stranger = admit(session_module, store, state_root, digest, username=USERNAME_OTHER)
    assert stranger.outcome == "denied"
    assert cluster.config_map_count(NAMESPACE) == 1


def test_different_profile_cannot_join(tmp_path: Path) -> None:
    session_module = load_contract_module("kimera.container.environment.session")
    profile_path, digest = write_profile(tmp_path)
    cluster = FakeCluster()
    store = open_run_lock(cluster, digest)
    state_root = tmp_path / "state"
    plant_state_fixture(state_root, "active_run", digest)

    modified = profile_path.read_bytes() + b"\n"
    modified_digest = hashlib.sha256(modified).hexdigest()
    assert modified_digest != digest

    result = admit(session_module, store, state_root, modified_digest)

    assert result.outcome == "denied"
    assert cluster.config_map_count(NAMESPACE) == 1
    surviving = cluster.config_map(NAMESPACE, expected_lock_name())
    assert surviving.data["run_id"] == RUN_ID
    assert surviving.data["profile_digest"] == digest


def test_working_directory_does_not_bypass_an_active_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session_module = load_contract_module("kimera.container.environment.session")
    _, digest = write_profile(tmp_path)
    cluster = FakeCluster()
    store = open_run_lock(cluster, digest)
    state_root = tmp_path / "state"
    plant_state_fixture(state_root, "active_run", digest)

    first_cwd = tmp_path / "first-cwd"
    second_cwd = tmp_path / "second-cwd"
    first_cwd.mkdir()
    second_cwd.mkdir()

    monkeypatch.chdir(first_cwd)
    first = admit(session_module, store, state_root, digest)
    assert first.outcome == "joined"
    assert first.run_id == RUN_ID

    monkeypatch.chdir(second_cwd)
    second = admit(session_module, store, state_root, digest)
    assert second.outcome in ("joined", "denied")
    assert second.outcome != "opened"
    if second.outcome == "joined":
        assert second.run_id == RUN_ID
    assert cluster.config_map_count(NAMESPACE) == 1
    assert not (second_cwd / ".kimera-state.json").exists()
    assert list(second_cwd.iterdir()) == []


def test_identity_incomplete_legacy_operation_blocks_automatic_cleanup(tmp_path: Path) -> None:
    recovery_module = load_contract_module("kimera.container.environment.recovery")
    _, digest = write_profile(tmp_path)
    cluster = FakeCluster()
    store = open_run_lock(cluster, digest)
    state_root = tmp_path / "state"
    plant_state_fixture(state_root, "identity_incomplete_run", digest)
    lock = store.read()
    store.compare_and_swap(lock.resource_version, phase="recovery-required")
    writes_before = list(cluster.write_log)

    result = recovery_module.recover_run(
        lock_store=store,
        state_root=state_root,
        cluster=cluster,
        now=NOW,
        post_cleanup_measurement_runner=post_cleanup_measurement_outcomes,
    )

    assert result.closed is False
    assert result.manual_recovery_required is True
    assert "00000000-0000-0000-0000-000000000101" in result.pending_operation_ids
    incomplete = [
        entry for entry in result.residual_objects if entry.kind is None or entry.name is None
    ]
    assert len(incomplete) == 1
    assert incomplete[0].api_version is None
    assert incomplete[0].uid is None
    assert store.read() is not None
    new_writes = cluster.write_log[len(writes_before) :]
    assert not any(entry.startswith("delete") for entry in new_writes)


def test_missing_guarded_journal_is_not_clean(tmp_path: Path) -> None:
    session_module = load_contract_module("kimera.container.environment.session")
    recovery_module = load_contract_module("kimera.container.environment.recovery")
    _, digest = write_profile(tmp_path)
    cluster = FakeCluster()
    store = open_run_lock(cluster, digest)
    state_root = tmp_path / "state"
    environment_dir = plant_state_fixture(state_root, "crashed_run", digest)
    (environment_dir / "journal.json").unlink()

    mutation = admit(session_module, store, state_root, digest)
    assert mutation.outcome == "denied"

    result = recovery_module.recover_run(
        lock_store=store,
        state_root=state_root,
        cluster=cluster,
        now=NOW,
        post_cleanup_measurement_runner=post_cleanup_measurement_outcomes,
    )
    assert result.closed is False
    assert result.manual_recovery_required is True
    assert store.read() is not None
