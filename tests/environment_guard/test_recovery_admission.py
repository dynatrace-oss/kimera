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
from typing import Any

from tests.environment_guard.support import (
    NAMESPACE,
    RUN_ID,
    USERNAME,
    load_contract_module,
)
from tests.environment_guard.test_measurements import post_cleanup_measurement_outcomes
from tests.environment_guard.test_run_lock import (
    NOW,
    RUN_ID_OTHER,
    FakeCluster,
    expected_lock_name,
    make_lock_store,
    open_run_lock,
    plant_state_fixture,
    write_profile,
)

VALID_UNTIL = datetime(2027, 1, 1, tzinfo=UTC)
EXPIRED_VALID_UNTIL = datetime(2026, 1, 1, 0, 1, tzinfo=UTC)
RESIDUE_UID = "00000000-0000-0000-0000-000000000030"
RESIDUE_NAME = "kimera-netpol-000000000010"
CRASHED_OPERATION_ID = "00000000-0000-0000-0000-000000000100"


def admit_recovery(
    session_module: Any, store: Any, state_root: Path, digest: str, **overrides: Any
) -> Any:
    kwargs: dict[str, Any] = {
        "lock_store": store,
        "state_root": state_root,
        "profile_digest": digest,
        "username": USERNAME,
        "now": NOW,
        "profile_valid_until": VALID_UNTIL,
        "check_tenant_binding": lambda: None,
    }
    kwargs.update(overrides)
    return session_module.admit_recovery(**kwargs)


def admit_experiment(
    session_module: Any, store: Any, state_root: Path, digest: str, **overrides: Any
) -> Any:
    kwargs: dict[str, Any] = {
        "lock_store": store,
        "state_root": state_root,
        "profile_digest": digest,
        "username": USERNAME,
        "now": NOW,
        "run_deadline_seconds": 900,
        "candidate_run_id": RUN_ID_OTHER,
        "profile_valid_until": VALID_UNTIL,
    }
    kwargs.update(overrides)
    return session_module.admit_experiment(**kwargs)


def plant_netpol_residue(cluster: FakeCluster) -> None:
    cluster.plant_object(
        api_version="networking.k8s.io/v1",
        kind="NetworkPolicy",
        namespace=NAMESPACE,
        name=RESIDUE_NAME,
        uid=RESIDUE_UID,
        labels={"app.kubernetes.io/managed-by": "kimera", "kimera.io/run-id": RUN_ID},
    )


def test_manual_recovery_requires_explicit_acknowledgement(tmp_path: Path) -> None:
    recovery_module = load_contract_module("kimera.container.environment.recovery")
    _, digest = write_profile(tmp_path)
    cluster = FakeCluster()
    store = open_run_lock(cluster, digest)
    state_root = tmp_path / "state"
    lock = store.read()
    store.compare_and_swap(lock.resource_version, phase="recovery-required")

    refused = recovery_module.complete_manual_recovery(
        lock_store=store, state_root=state_root, cluster=cluster, now=NOW, acknowledge=False
    )
    assert refused.closed is False
    assert store.read() is not None

    confirmed = recovery_module.complete_manual_recovery(
        lock_store=store, state_root=state_root, cluster=cluster, now=NOW, acknowledge=True
    )
    assert confirmed.closed is True
    assert store.read() is None


def test_expired_profile_still_permits_recovery(tmp_path: Path) -> None:
    session_module = load_contract_module("kimera.container.environment.session")
    profile_path, digest = write_profile(tmp_path)
    cluster = FakeCluster()
    store = open_run_lock(cluster, digest)
    state_root = tmp_path / "state"
    plant_state_fixture(state_root, "crashed_run", digest)

    result = admit_recovery(
        session_module, store, state_root, digest, profile_valid_until=EXPIRED_VALID_UNTIL
    )
    assert result.outcome == "admitted"

    tampered_digest = hashlib.sha256(profile_path.read_bytes() + b"\n").hexdigest()
    crossover = admit_recovery(
        session_module, store, state_root, tampered_digest, profile_valid_until=EXPIRED_VALID_UNTIL
    )
    assert crossover.outcome == "denied"

    mutation = admit_experiment(
        session_module, store, state_root, digest, profile_valid_until=EXPIRED_VALID_UNTIL
    )
    assert mutation.outcome == "denied"


def test_dynatrace_outage_does_not_trap_residue(tmp_path: Path) -> None:
    session_module = load_contract_module("kimera.container.environment.session")
    _, digest = write_profile(tmp_path)
    cluster = FakeCluster()
    store = open_run_lock(cluster, digest)
    state_root = tmp_path / "state"
    plant_state_fixture(state_root, "crashed_run", digest)
    lock = store.read()
    store.compare_and_swap(lock.resource_version, phase="recovery-required")

    tenant_calls = {"count": 0}

    def outage_binding() -> None:
        tenant_calls["count"] += 1
        raise ConnectionError("entities api unavailable")

    result = admit_recovery(
        session_module, store, state_root, digest, check_tenant_binding=outage_binding
    )
    assert result.outcome == "admitted"
    assert tenant_calls["count"] == 0
    assert "tenant_binding" in result.relaxations


def test_recovery_cannot_become_a_new_experiment(tmp_path: Path) -> None:
    session_module = load_contract_module("kimera.container.environment.session")
    _, digest = write_profile(tmp_path)
    cluster = FakeCluster()
    state_root = tmp_path / "state"
    store = make_lock_store(cluster)

    orphan = admit_recovery(
        session_module, store, state_root, digest, profile_valid_until=EXPIRED_VALID_UNTIL
    )
    assert orphan.outcome == "denied"
    assert cluster.config_map_count(NAMESPACE) == 0

    open_run_lock(cluster, digest)
    plant_state_fixture(state_root, "crashed_run", digest)
    relaxed = admit_recovery(
        session_module, store, state_root, digest, profile_valid_until=EXPIRED_VALID_UNTIL
    )
    assert relaxed.outcome == "admitted"
    assert relaxed.outcome not in ("opened", "joined")

    mutation = admit_experiment(
        session_module, store, state_root, digest, profile_valid_until=EXPIRED_VALID_UNTIL
    )
    assert mutation.outcome == "denied"
    assert cluster.object_write_log() == []
    assert cluster.config_map_count(NAMESPACE) == 1


def test_crash_leaves_the_environment_blocked(tmp_path: Path) -> None:
    session_module = load_contract_module("kimera.container.environment.session")
    recovery_module = load_contract_module("kimera.container.environment.recovery")
    _, digest = write_profile(tmp_path)
    cluster = FakeCluster()
    store = open_run_lock(cluster, digest)
    state_root = tmp_path / "state"
    plant_state_fixture(state_root, "crashed_run", digest)
    plant_netpol_residue(cluster)
    lock = store.read()
    store.compare_and_swap(lock.resource_version, active_operation_id=CRASHED_OPERATION_ID)

    mutation = admit_experiment(session_module, store, state_root, digest)
    assert mutation.outcome == "denied"
    assert cluster.object_write_log() == []

    status = recovery_module.recover_run(
        lock_store=store,
        state_root=state_root,
        cluster=cluster,
        now=NOW,
        post_cleanup_measurement_runner=post_cleanup_measurement_outcomes,
    )
    assert status.closed is False
    assert store.read() is not None
    assert store.read().phase in ("recovery-required", "cleaning")
    assert CRASHED_OPERATION_ID in status.pending_operation_ids


def test_recovery_reports_exact_residue(tmp_path: Path) -> None:
    recovery_module = load_contract_module("kimera.container.environment.recovery")
    _, digest = write_profile(tmp_path)
    cluster = FakeCluster()
    store = open_run_lock(cluster, digest)
    state_root = tmp_path / "state"
    plant_state_fixture(state_root, "crashed_run", digest)
    plant_netpol_residue(cluster)
    lock = store.read()
    store.compare_and_swap(lock.resource_version, phase="recovery-required")

    status = recovery_module.recover_run(
        lock_store=store,
        state_root=state_root,
        cluster=cluster,
        now=NOW,
        post_cleanup_measurement_runner=post_cleanup_measurement_outcomes,
    )

    residue = {
        (entry.api_version, entry.kind, entry.namespace, entry.name): entry
        for entry in status.residual_objects
    }
    key = ("networking.k8s.io/v1", "NetworkPolicy", NAMESPACE, RESIDUE_NAME)
    assert key in residue
    assert residue[key].uid == RESIDUE_UID
    assert residue[key].resource_version is None
    assert CRASHED_OPERATION_ID in status.pending_operation_ids
    assert status.run_id == RUN_ID
    assert status.closed is False


def test_verified_recovery_unblocks_the_environment(tmp_path: Path) -> None:
    session_module = load_contract_module("kimera.container.environment.session")
    recovery_module = load_contract_module("kimera.container.environment.recovery")
    _, digest = write_profile(tmp_path)
    cluster = FakeCluster()
    store = open_run_lock(cluster, digest)
    state_root = tmp_path / "state"
    plant_state_fixture(state_root, "crashed_run", digest)
    plant_netpol_residue(cluster)
    lock = store.read()
    store.compare_and_swap(lock.resource_version, phase="recovery-required")

    cluster.plant_object(
        api_version="networking.k8s.io/v1",
        kind="NetworkPolicy",
        namespace=NAMESPACE,
        name="external-drift-netpol",
        uid="00000000-0000-0000-0000-000000000040",
    )
    drifted = recovery_module.recover_run(
        lock_store=store,
        state_root=state_root,
        cluster=cluster,
        now=NOW,
        post_cleanup_measurement_runner=post_cleanup_measurement_outcomes,
    )
    assert drifted.closed is False
    assert store.read() is not None, "lock must survive failed verification"
    assert (
        cluster.get_object(
            "networking.k8s.io/v1", "NetworkPolicy", NAMESPACE, "external-drift-netpol"
        )
        is not None
    )

    assert cluster.delete_object(
        "networking.k8s.io/v1", "NetworkPolicy", NAMESPACE, "external-drift-netpol"
    )
    cluster.write_log.clear()

    result = recovery_module.recover_run(
        lock_store=store,
        state_root=state_root,
        cluster=cluster,
        now=NOW,
        post_cleanup_measurement_runner=post_cleanup_measurement_outcomes,
    )
    assert result.closed is True
    assert (
        cluster.get_object("networking.k8s.io/v1", "NetworkPolicy", NAMESPACE, RESIDUE_NAME) is None
    )
    assert store.read() is None

    phases = [entry.get("phase") for entry in cluster.replace_history]
    assert "closed" in phases
    assert cluster.write_log[-1] == f"delete configmap {NAMESPACE}/{expected_lock_name()}"

    reopened = admit_experiment(session_module, make_lock_store(cluster), state_root, digest)
    assert reopened.outcome == "opened"
    assert reopened.run_id == RUN_ID_OTHER
