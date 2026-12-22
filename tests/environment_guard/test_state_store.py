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
import os
import stat
from pathlib import Path
from typing import Any

import pytest

from tests.environment_guard.support import CLUSTER_UID, NAMESPACE_UID, RUN_ID, load_contract_module
from tests.environment_guard.test_run_lock import (
    NOW,
    VALID_UNTIL,
    FakeCluster,
    environment_key,
    open_run_lock,
    plant_state_fixture,
    write_profile,
)

STATE_CONTENT_V1 = json.dumps({"schema_version": 1, "marker": "first"}).encode()
STATE_CONTENT_V2 = json.dumps({"schema_version": 1, "marker": "second"}).encode()


def make_state_store(state_store_module: Any, root: Path) -> Any:
    return state_store_module.StateStore(root)


def consistent(store_module: Any, state_root: Path, digest: str) -> Any:
    return store_module.check_run_consistency(
        state_root,
        cluster_uid=CLUSTER_UID,
        namespace_uid=NAMESPACE_UID,
        run_id=RUN_ID,
        profile_digest=digest,
    )


def test_world_writable_state_directory_is_rejected(tmp_path: Path) -> None:
    state_store_module = load_contract_module("kimera.container.environment.state_store")
    root = tmp_path.resolve() / "state"

    root.mkdir(mode=0o700)
    root.chmod(0o700)
    store = make_state_store(state_store_module, root)
    target = store.environment_dir(CLUSTER_UID, NAMESPACE_UID) / "run.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    store.write_bytes(target, STATE_CONTENT_V1)
    assert stat.S_IMODE(target.stat().st_mode) & 0o077 == 0

    for mode in (0o777, 0o770, 0o707):
        root.chmod(mode)
        with pytest.raises(state_store_module.StateIntegrityError):
            make_state_store(state_store_module, root)
        root.chmod(0o700)

    other = tmp_path.resolve() / "created-on-open"
    assert not other.exists()
    make_state_store(state_store_module, other)
    assert stat.S_IMODE(other.stat().st_mode) == 0o700


def test_symlinked_state_path_is_rejected(tmp_path: Path) -> None:
    state_store_module = load_contract_module("kimera.container.environment.state_store")
    real_dir = tmp_path.resolve() / "real-state"
    real_dir.mkdir()
    link = tmp_path / "linked-state"
    link.symlink_to(real_dir)

    with pytest.raises(state_store_module.StateIntegrityError):
        make_state_store(state_store_module, link)

    non_canonical = tmp_path.resolve() / "padding" / ".." / "real-state"
    with pytest.raises(state_store_module.StateIntegrityError):
        make_state_store(state_store_module, non_canonical)

    store = make_state_store(state_store_module, real_dir)
    environment_dir = real_dir / environment_key()
    environment_dir.mkdir()
    genuine = environment_dir / "journal.json"
    genuine.write_bytes(b"{}")
    target_copy = environment_dir / "elsewhere.json"
    target_copy.write_bytes(b"{}")
    genuine.unlink()
    genuine.symlink_to(target_copy)
    with pytest.raises(state_store_module.StateIntegrityError):
        store.read_bytes(genuine)


def test_inconsistent_cross_file_state_blocks_mutation(tmp_path: Path) -> None:
    state_store_module = load_contract_module("kimera.container.environment.state_store")
    session_module = load_contract_module("kimera.container.environment.session")
    _, digest = write_profile(tmp_path)
    cluster = FakeCluster()
    store = open_run_lock(cluster, digest)
    state_root = tmp_path / "state"
    environment_dir = plant_state_fixture(state_root, "crashed_run", digest)

    baseline_report = consistent(state_store_module, state_root, digest)
    assert baseline_report.consistent is True

    journal_path = environment_dir / "journal.json"

    digest_tampered = json.loads(journal_path.read_text(encoding="utf-8"))
    digest_tampered["profile_digest"] = "0" * 64
    journal_path.write_text(json.dumps(digest_tampered), encoding="utf-8")
    assert consistent(state_store_module, state_root, digest).consistent is False
    mutation = session_module.admit_experiment(
        lock_store=store,
        state_root=state_root,
        profile_digest=digest,
        username="system:serviceaccount:example:example",
        now=NOW,
        run_deadline_seconds=900,
        candidate_run_id="00000000-0000-0000-0000-000000000020",
        profile_valid_until=VALID_UNTIL,
    )
    assert mutation.outcome == "denied"

    plant_state_fixture(state_root, "crashed_run", digest)
    duplicated = json.loads(journal_path.read_text(encoding="utf-8"))
    duplicated["operations"].append(dict(duplicated["operations"][0]))
    journal_path.write_text(json.dumps(duplicated), encoding="utf-8")
    assert consistent(state_store_module, state_root, digest).consistent is False

    plant_state_fixture(state_root, "crashed_run", digest)
    run_tampered = json.loads((environment_dir / "run.json").read_text(encoding="utf-8"))
    run_tampered["run_id"] = "00000000-0000-0000-0000-000000000099"
    (environment_dir / "run.json").write_text(json.dumps(run_tampered), encoding="utf-8")
    assert consistent(state_store_module, state_root, digest).consistent is False

    plant_state_fixture(state_root, "crashed_run", digest)
    journal_path.write_bytes(b'{"schema_version": 3, "operations": [')
    assert consistent(state_store_module, state_root, digest).consistent is False

    journal_path.unlink()
    assert consistent(state_store_module, state_root, digest).consistent is False


def test_state_write_is_atomic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state_store_module = load_contract_module("kimera.container.environment.state_store")
    root = tmp_path.resolve() / "state"
    store = make_state_store(state_store_module, root)
    target = root / "run.json"

    store.write_bytes(target, STATE_CONTENT_V1)
    assert target.read_bytes() == STATE_CONTENT_V1

    real_replace = os.replace
    calls = {"count": 0}

    def failing_replace(src: str, dst: str) -> None:
        calls["count"] += 1
        if calls["count"] == 1:
            raise OSError("simulated crash mid-write")
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", failing_replace)
    with pytest.raises(OSError, match="simulated crash"):
        store.write_bytes(target, STATE_CONTENT_V2)
    monkeypatch.undo()

    assert target.read_bytes() == STATE_CONTENT_V1
    store.write_bytes(target, STATE_CONTENT_V2)
    assert target.read_bytes() == STATE_CONTENT_V2
    leftovers = [entry for entry in root.iterdir() if entry.name != target.name]
    assert leftovers == []
    assert json.loads(target.read_bytes()) == {"schema_version": 1, "marker": "second"}
