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
import json
import threading
from pathlib import Path
from typing import Any

import pytest

from tests.environment_guard.approval_support import (
    APPROVAL_NOW,
    EXPIRES_AT,
    NONCE_A,
    NOT_BEFORE,
    approval_payload,
    artifact_digest,
    generate_approval_key,
    plant_approval_state_fixture,
    write_approval_profile,
    write_artifact,
)
from tests.environment_guard.support import (
    CLUSTER_UID,
    NAMESPACE,
    NAMESPACE_UID,
    RUN_ID,
    USERNAME,
    load_contract_module,
)
from tests.environment_guard.test_run_lock import (
    DEADLINE_EXPIRY,
    NOW,
    RUN_ID_OTHER,
    VALID_UNTIL,
    FakeCluster,
    environment_key,
    expected_lock_name,
    make_lock_store,
    open_run_lock,
    plant_state_fixture,
    write_profile,
)

DOMAIN_MODULE = "kimera.domain.approval"
SESSION_MODULE = "kimera.container.environment.session"
STATE_STORE_MODULE = "kimera.container.environment.state_store"


def _grant(
    domain: Any,
    profile_path: Path,
    artifact_path: Path,
    *,
    nonce: str,
    key: Any,
) -> Any:
    payload = domain.ApprovalPayload.model_validate(approval_payload(profile_path, nonce=nonce))
    return domain.ApprovalGrant(
        payload=payload,
        artifact_digest=artifact_digest(artifact_path),
        key_fingerprint=key.fingerprint,
    )


def _admit_with_grant(session: Any, store: Any, state_root: Path, digest: str, grant: Any) -> Any:
    return session.admit_experiment(
        lock_store=store,
        state_root=state_root,
        profile_digest=digest,
        username=USERNAME,
        now=APPROVAL_NOW,
        run_deadline_seconds=900,
        candidate_run_id=RUN_ID,
        profile_valid_until=VALID_UNTIL,
        approval=grant,
    )


def test_approval_free_lock_round_trip_is_unchanged(tmp_path: Path) -> None:
    _, digest = write_profile(tmp_path)
    cluster = FakeCluster()
    store = make_lock_store(cluster)

    acquisition = store.acquire(
        run_id=RUN_ID,
        profile_digest=digest,
        deadline_expiry=DEADLINE_EXPIRY,
    )

    assert acquisition.created is True
    assert getattr(acquisition.lock, "approval_digest", None) is None
    body = cluster.config_map(NAMESPACE, expected_lock_name())
    assert "approval_digest" not in body.data
    assert set(body.data) == {
        "run_id",
        "phase",
        "profile_digest",
        "active_operation_id",
        "deadline_expiry",
        "schema_version",
    }


def test_approval_lock_records_only_the_digest(tmp_path: Path) -> None:
    key = generate_approval_key()
    profile_path = write_approval_profile(tmp_path, [key])
    artifact_path = write_artifact(
        tmp_path / "approval.jws",
        approval_payload(profile_path),
        key,
    )
    digest = hashlib.sha256(profile_path.read_bytes()).hexdigest()
    cluster = FakeCluster()
    store = make_lock_store(cluster)

    acquisition = store.acquire(
        run_id=RUN_ID,
        profile_digest=digest,
        deadline_expiry=DEADLINE_EXPIRY,
        approval_digest=artifact_digest(artifact_path),
    )

    assert acquisition.created is True
    assert acquisition.lock.approval_digest == artifact_digest(artifact_path)
    body = cluster.config_map(NAMESPACE, expected_lock_name())
    assert body.data["approval_digest"] == artifact_digest(artifact_path)
    assert set(body.data) == {
        "run_id",
        "phase",
        "profile_digest",
        "active_operation_id",
        "deadline_expiry",
        "schema_version",
        "approval_digest",
    }


@pytest.mark.parametrize("value", ["A" * 64, "not-a-sha256", ""])
def test_lock_approval_digest_validation_is_strict(tmp_path: Path, value: str) -> None:
    _, digest = write_profile(tmp_path)
    cluster = FakeCluster()
    store = make_lock_store(cluster)

    with pytest.raises(ValueError, match="approval digest"):
        store.acquire(
            run_id=RUN_ID,
            profile_digest=digest,
            deadline_expiry=DEADLINE_EXPIRY,
            approval_digest=value,
        )


def test_opening_consumes_the_approval(tmp_path: Path) -> None:
    domain = load_contract_module(DOMAIN_MODULE)
    session = load_contract_module(SESSION_MODULE)
    key = generate_approval_key()
    profile_path = write_approval_profile(tmp_path, [key])
    artifact_path = write_artifact(
        tmp_path / "approval.jws",
        approval_payload(profile_path),
        key,
    )
    digest = hashlib.sha256(profile_path.read_bytes()).hexdigest()
    cluster = FakeCluster()
    store = make_lock_store(cluster)
    state_root = tmp_path / "state"
    grant = _grant(domain, profile_path, artifact_path, nonce=NONCE_A, key=key)

    result = _admit_with_grant(session, store, state_root, digest, grant)

    assert result.outcome == "opened"
    environment_dir = state_root / environment_key()
    ledger = json.loads((environment_dir / "approvals.json").read_text(encoding="utf-8"))
    assert ledger["entries"] == [
        {
            "nonce": NONCE_A,
            "artifact_digest": artifact_digest(artifact_path),
            "run_id": RUN_ID,
            "key_fingerprint": grant.key_fingerprint,
            "not_before": NOT_BEFORE,
            "expires_at": EXPIRES_AT,
            "consumed_at": "2026-06-01T12:00:00Z",
        }
    ]
    lock = cluster.config_map(NAMESPACE, expected_lock_name())
    assert lock.data["approval_digest"] == artifact_digest(artifact_path)
    run_document = json.loads((environment_dir / "run.json").read_text(encoding="utf-8"))
    assert run_document["approval_evidence"]["nonce"] == NONCE_A


def test_approval_free_initial_state_round_trip_is_unchanged(tmp_path: Path) -> None:
    session = load_contract_module(SESSION_MODULE)
    _, digest = write_profile(tmp_path)
    cluster = FakeCluster()
    store = make_lock_store(cluster)
    state_root = tmp_path / "state"

    result = session.admit_experiment(
        lock_store=store,
        state_root=state_root,
        profile_digest=digest,
        username=USERNAME,
        now=NOW,
        run_deadline_seconds=900,
        candidate_run_id=RUN_ID,
        profile_valid_until=VALID_UNTIL,
    )

    assert result.outcome == "opened"
    environment_dir = state_root / environment_key()
    run_document = json.loads((environment_dir / "run.json").read_text(encoding="utf-8"))
    assert "approval_scope" not in run_document
    assert "approval_evidence" not in run_document
    assert not (environment_dir / "approvals.json").exists()


def test_absent_ledger_is_empty_and_malformed_ledger_is_inconsistent(tmp_path: Path) -> None:
    approval_state = load_contract_module("kimera.container.environment.approval_state")
    state_store_module = load_contract_module(STATE_STORE_MODULE)
    _, digest = write_profile(tmp_path)
    state_root = tmp_path / "state"
    environment_dir = plant_approval_state_fixture(state_root, digest)
    (environment_dir / "approvals.json").unlink()

    ledger = approval_state.read_approval_ledger(
        state_root,
        cluster_uid=CLUSTER_UID,
        namespace_uid=NAMESPACE_UID,
    )
    assert ledger.entries == ()

    (environment_dir / "approvals.json").write_text("{not-json", encoding="utf-8")
    report = state_store_module.check_run_consistency(
        state_root,
        cluster_uid=CLUSTER_UID,
        namespace_uid=NAMESPACE_UID,
        run_id=RUN_ID,
        profile_digest=digest,
        approval_digest="a" * 64,
    )
    assert report.consistent is False
    assert any("approvals.json" in problem for problem in report.problems)


def test_malformed_ledger_does_not_regress_approval_free_join(tmp_path: Path) -> None:
    session = load_contract_module(SESSION_MODULE)
    _, digest = write_profile(tmp_path)
    cluster = FakeCluster()
    store = open_run_lock(cluster, digest)
    state_root = tmp_path / "state"
    environment_dir = plant_state_fixture(state_root, "active_run", digest)
    (environment_dir / "approvals.json").write_text("{not-json", encoding="utf-8")

    result = session.admit_experiment(
        lock_store=store,
        state_root=state_root,
        profile_digest=digest,
        username=USERNAME,
        now=NOW,
        run_deadline_seconds=900,
        candidate_run_id=RUN_ID_OTHER,
        profile_valid_until=VALID_UNTIL,
    )

    assert result.outcome == "joined"
    assert result.run_id == RUN_ID


def test_malformed_ledger_fails_approval_bound_join(tmp_path: Path) -> None:
    session = load_contract_module(SESSION_MODULE)
    key = generate_approval_key()
    profile_path = write_approval_profile(tmp_path, [key])
    digest = hashlib.sha256(profile_path.read_bytes()).hexdigest()
    cluster = FakeCluster()
    store = make_lock_store(cluster)
    acquisition = store.acquire(
        run_id=RUN_ID,
        profile_digest=digest,
        deadline_expiry=DEADLINE_EXPIRY,
        approval_digest="a" * 64,
    )
    assert acquisition.created is True
    state_root = tmp_path / "state"
    environment_dir = plant_approval_state_fixture(state_root, digest)
    (environment_dir / "approvals.json").write_text("{not-json", encoding="utf-8")

    result = session.admit_experiment(
        lock_store=store,
        state_root=state_root,
        profile_digest=digest,
        username=USERNAME,
        now=NOW,
        run_deadline_seconds=900,
        candidate_run_id=RUN_ID_OTHER,
        profile_valid_until=VALID_UNTIL,
    )

    assert result.outcome == "denied"
    assert result.reason == "local run state is inconsistent"


def test_ledger_inconsistent_with_the_lock_digest_fails_closed(tmp_path: Path) -> None:
    state_store_module = load_contract_module(STATE_STORE_MODULE)
    _, digest = write_profile(tmp_path)
    state_root = tmp_path / "state"
    plant_approval_state_fixture(state_root, digest, artifact_digest_value="a" * 64)

    report = state_store_module.check_run_consistency(
        state_root,
        cluster_uid=CLUSTER_UID,
        namespace_uid=NAMESPACE_UID,
        run_id=RUN_ID,
        profile_digest=digest,
        approval_digest="c" * 64,
    )

    assert report.consistent is False
    assert any("approval" in problem for problem in report.problems)


def test_consumption_evidence_survives_run_closure(tmp_path: Path) -> None:
    _, digest = write_profile(tmp_path)
    state_root = tmp_path / "state"
    environment_dir = plant_approval_state_fixture(state_root, digest)
    cluster = FakeCluster()
    store = make_lock_store(cluster)
    acquisition = store.acquire(
        run_id=RUN_ID,
        profile_digest=digest,
        deadline_expiry=DEADLINE_EXPIRY,
        approval_digest="a" * 64,
    )
    assert acquisition.created is True

    assert store.delete() is True

    ledger = json.loads((environment_dir / "approvals.json").read_text(encoding="utf-8"))
    assert [entry["nonce"] for entry in ledger["entries"]] == [NONCE_A]


def test_concurrent_openings_bind_one_run(tmp_path: Path) -> None:
    domain = load_contract_module(DOMAIN_MODULE)
    session = load_contract_module(SESSION_MODULE)
    key = generate_approval_key()
    profile_path = write_approval_profile(tmp_path, [key])
    artifact_path = write_artifact(
        tmp_path / "approval.jws",
        approval_payload(profile_path),
        key,
    )
    digest = hashlib.sha256(profile_path.read_bytes()).hexdigest()
    grant = _grant(domain, profile_path, artifact_path, nonce=NONCE_A, key=key)
    cluster = FakeCluster()
    state_root = tmp_path / "state"
    results: list[Any] = []

    def attempt(run_id: str) -> None:
        results.append(
            session.admit_experiment(
                lock_store=make_lock_store(cluster),
                state_root=state_root,
                profile_digest=digest,
                username=USERNAME,
                now=APPROVAL_NOW,
                run_deadline_seconds=900,
                candidate_run_id=run_id,
                profile_valid_until=VALID_UNTIL,
                approval=grant,
            )
        )

    threads = [
        threading.Thread(target=attempt, args=(RUN_ID,)),
        threading.Thread(target=attempt, args=(RUN_ID_OTHER,)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert len(results) == 2
    outcomes = [result.outcome for result in results]
    assert outcomes.count("opened") == 1
    assert (outcomes.count("joined") + outcomes.count("denied")) == 1
    opened = next(result for result in results if result.outcome == "opened")
    assert opened.run_id in {RUN_ID, RUN_ID_OTHER}
    assert cluster.config_map_count(NAMESPACE) == 1
    lock = cluster.config_map(NAMESPACE, expected_lock_name())
    assert lock.data["approval_digest"] == artifact_digest(artifact_path)


def test_join_state_carries_no_artifact_dependency(tmp_path: Path) -> None:
    session = load_contract_module(SESSION_MODULE)
    _, digest = write_profile(tmp_path)
    cluster = FakeCluster()
    store = open_run_lock(cluster, digest)
    state_root = tmp_path / "state"
    plant_state_fixture(state_root, "active_run", digest)

    result = session.admit_experiment(
        lock_store=store,
        state_root=state_root,
        profile_digest=digest,
        username=USERNAME,
        now=NOW,
        run_deadline_seconds=900,
        candidate_run_id=RUN_ID_OTHER,
        profile_valid_until=VALID_UNTIL,
    )

    assert result.outcome == "joined"
    assert result.run_id == RUN_ID
