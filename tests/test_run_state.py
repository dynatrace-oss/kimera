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

import pytest

from kimera.container.environment.run_state import RunStateStore
from kimera.container.environment.session_state import write_initial_state
from kimera.container.environment.state_store import StateIntegrityError, StateStore
from kimera.domain.object_ref import ObjectRef, ObjectScope

CLUSTER_UID = "00000000-0000-0000-0000-000000000001"
NAMESPACE_UID = "00000000-0000-0000-0000-000000000002"
RUN_ID = "00000000-0000-0000-0000-000000000010"
DIGEST = "a" * 64


def object_ref(name: str = "probe") -> ObjectRef:
    return ObjectRef(
        api_version="v1",
        kind="Pod",
        name=name,
        namespace="example",
        scope=ObjectScope.NAMESPACED,
        uid="probe-uid",
        resource_version="7",
    )


def make_store(tmp_path: Path, run_id: str = RUN_ID) -> RunStateStore:
    root = tmp_path / "state"
    state_store = StateStore(root)
    if not (state_store.environment_dir(CLUSTER_UID, NAMESPACE_UID) / "run.json").exists():
        write_initial_state(
            state_store,
            cluster_uid=CLUSTER_UID,
            namespace_uid=NAMESPACE_UID,
            run_id=run_id,
            profile_digest=DIGEST,
            username="creator",
            now=datetime(2027, 1, 1, tzinfo=UTC),
        )
    return RunStateStore(
        state_store=state_store,
        path=state_store.environment_dir(CLUSTER_UID, NAMESPACE_UID) / "run.json",
        run_id=run_id,
        cluster_uid=CLUSTER_UID,
        namespace_uid=NAMESPACE_UID,
        profile_digest=DIGEST,
        clock=lambda: datetime(2027, 1, 1, tzinfo=UTC),
    )


def test_guard_object_tracking_survives_process_restart(tmp_path: Path) -> None:
    first = make_store(tmp_path)
    reference = object_ref()

    first.track_guard_object(reference, "measurement-probe")
    restarted = make_store(tmp_path)

    assert restarted.is_tracked_guard_object(reference, "measurement-probe") is True
    assert restarted.tracked_guard_objects(purpose="measurement-probe") == (reference,)


def test_untrack_leaves_a_durable_tombstone(tmp_path: Path) -> None:
    first = make_store(tmp_path)
    reference = object_ref()
    first.track_guard_object(reference, "measurement-probe")

    first.untrack_guard_object(reference, "measurement-probe")
    restarted = make_store(tmp_path)

    assert restarted.is_tracked_guard_object(reference, "measurement-probe") is False
    assert restarted.tracked_guard_objects() == ()


def test_run_state_rejects_another_run(tmp_path: Path) -> None:
    make_store(tmp_path)
    root = tmp_path / "state"
    state_store = StateStore(root)

    with pytest.raises(StateIntegrityError, match="admitted run"):
        RunStateStore(
            state_store=state_store,
            path=state_store.environment_dir(CLUSTER_UID, NAMESPACE_UID) / "run.json",
            run_id="00000000-0000-0000-0000-000000000099",
            cluster_uid=CLUSTER_UID,
            namespace_uid=NAMESPACE_UID,
            profile_digest=DIGEST,
        )


def test_duplicate_active_guard_object_is_rejected(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    reference = object_ref()
    store.track_guard_object(reference, "measurement-probe")

    with pytest.raises(StateIntegrityError, match="already tracked"):
        store.track_guard_object(reference, "measurement-probe")
