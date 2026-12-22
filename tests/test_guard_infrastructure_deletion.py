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

from copy import deepcopy
from datetime import UTC, datetime
from typing import Any

import pytest

from kimera.container.mutation.guarded_writer import GuardedMutationWriter
from kimera.domain.mutation import EffectSpec, MutationDeniedError
from kimera.domain.object_ref import ObjectRef, ObjectScope

RUN_ID = "00000000-0000-0000-0000-000000000010"
NAMESPACE = "example"


class FakeSession:
    run_id = RUN_ID
    namespace = NAMESPACE
    mutation_families = frozenset({"run_probe_pod"})
    phase = "open"
    run_deadline = datetime(2027, 1, 1, tzinfo=UTC)


class FakePolicy:
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def authorize(
        self, write_class: str, family: str | None = None, recovery: bool = False
    ) -> None:
        del recovery
        self.events.append(f"policy:{write_class}:{family or '-'}")


class FakeWriteHandler:
    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.objects: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.deleted_targets: list[ObjectRef] = []

    def seed(self, manifest: dict[str, Any], uid: str, resource_version: str) -> None:
        stored = deepcopy(manifest)
        stored["metadata"]["uid"] = uid
        stored["metadata"]["resourceVersion"] = resource_version
        metadata = stored["metadata"]
        self.objects[(stored["kind"], metadata.get("namespace", ""), metadata["name"])] = stored

    def get_object(self, object_ref: ObjectRef) -> dict[str, Any] | None:
        key = (object_ref.kind or "", object_ref.namespace or "", object_ref.name or "")
        value = self.objects.get(key)
        return deepcopy(value) if value is not None else None

    def delete_owned_object(self, effect: EffectSpec) -> ObjectRef:
        target = effect.target
        self.deleted_targets.append(target)
        key = (target.kind or "", target.namespace or "", target.name or "")
        live = self.objects[key]
        metadata = live["metadata"]
        if metadata["uid"] != target.uid:
            raise ValueError("uid mismatch")
        self.events.append(f"api:delete:{target.kind}/{target.name}")
        del self.objects[key]
        return target


class FakeRunState:
    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.tracked: set[tuple[str, str, str, str]] = set()

    def track(self, object_ref: ObjectRef, purpose: str) -> None:
        self.tracked.add(
            (object_ref.kind or "", object_ref.namespace or "", object_ref.name or "", purpose)
        )

    def is_tracked_guard_object(self, object_ref: ObjectRef, purpose: str) -> bool:
        key = (object_ref.kind or "", object_ref.namespace or "", object_ref.name or "", purpose)
        return key in self.tracked

    def untrack_guard_object(self, object_ref: ObjectRef, purpose: str) -> None:
        key = (object_ref.kind or "", object_ref.namespace or "", object_ref.name or "", purpose)
        self.tracked.remove(key)
        self.events.append(f"run-state:untrack:{purpose}")


class FakeBudget:
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def reserve(self, count: int) -> bool:
        self.events.append(f"budget:reserve:{count}")
        return True

    def release(self, count: int) -> None:
        self.events.append(f"budget:release:{count}")


class FakeJournal:
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def record_intent(self, *args: Any, **kwargs: Any) -> str:
        del args, kwargs
        self.events.append("journal:intent")
        return "00000000-0000-0000-0000-000000000099"


class FakeLock:
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def acquire_active_operation(self, operation_id: str) -> bool:
        del operation_id
        self.events.append("lock:acquire")
        return True


def pod_manifest(name: str = "measurement-probe") -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "namespace": NAMESPACE,
            "labels": {
                "app.kubernetes.io/managed-by": "kimera",
                "kimera.io/run-id": RUN_ID,
            },
        },
    }


def pod_ref(name: str = "measurement-probe") -> ObjectRef:
    return ObjectRef(
        api_version="v1",
        kind="Pod",
        name=name,
        namespace=NAMESPACE,
        scope=ObjectScope.NAMESPACED,
        uid="probe-uid",
        resource_version="7",
    )


def harness() -> tuple[GuardedMutationWriter, FakeWriteHandler, FakeRunState, list[str]]:
    events: list[str] = []
    handler = FakeWriteHandler(events)
    run_state = FakeRunState(events)
    writer = GuardedMutationWriter(
        session=FakeSession(),
        journal_store=FakeJournal(events),
        write_handler=handler,
        lock_store=FakeLock(events),
        budget=FakeBudget(events),
        policy=FakePolicy(events),
        run_state=run_state,
        clock=lambda: datetime(2026, 1, 1, tzinfo=UTC),
    )
    return writer, handler, run_state, events


def test_tracked_guard_object_deletes_without_budget_journal_or_active_lock() -> None:
    writer, handler, run_state, events = harness()
    reference = pod_ref()
    handler.seed(pod_manifest(), uid="probe-uid", resource_version="7")
    run_state.track(reference, "measurement-probe")

    result = writer.delete_guard_infrastructure_object(reference, purpose="measurement-probe")

    assert result.uid == "probe-uid"
    assert events == [
        "policy:guard-infrastructure:-",
        "api:delete:Pod/measurement-probe",
        "run-state:untrack:measurement-probe",
    ]


def test_untracked_object_is_denied_before_api_write() -> None:
    writer, handler, _run_state, events = harness()
    handler.seed(pod_manifest(), uid="probe-uid", resource_version="7")

    with pytest.raises(MutationDeniedError, match="not tracked guard infrastructure"):
        writer.delete_guard_infrastructure_object(pod_ref(), purpose="measurement-probe")

    assert events == ["policy:guard-infrastructure:-"]
    assert handler.objects


def test_wrong_purpose_is_denied_before_api_write() -> None:
    writer, handler, run_state, _events = harness()
    reference = pod_ref()
    handler.seed(pod_manifest(), uid="probe-uid", resource_version="7")
    run_state.track(reference, "measurement-probe")

    with pytest.raises(MutationDeniedError, match="not tracked guard infrastructure"):
        writer.delete_guard_infrastructure_object(reference, purpose="other")

    assert handler.objects


def test_replaced_object_uid_is_denied_before_api_write() -> None:
    writer, handler, run_state, _events = harness()
    reference = pod_ref()
    handler.seed(pod_manifest(), uid="replacement-uid", resource_version="7")
    run_state.track(reference, "measurement-probe")

    with pytest.raises(MutationDeniedError, match="UID precondition"):
        writer.delete_guard_infrastructure_object(reference, purpose="measurement-probe")

    assert handler.objects


def test_status_resource_version_drift_uses_live_precondition_with_same_uid() -> None:
    writer, handler, run_state, _events = harness()
    reference = pod_ref()
    handler.seed(pod_manifest(), uid="probe-uid", resource_version="12")
    run_state.track(reference, "measurement-probe")

    writer.delete_guard_infrastructure_object(reference, purpose="measurement-probe")

    assert handler.deleted_targets[0].resource_version == "12"


def test_already_absent_tracked_object_is_untracked_without_a_write() -> None:
    writer, _handler, run_state, events = harness()
    reference = pod_ref()
    run_state.track(reference, "measurement-probe")

    result = writer.delete_guard_infrastructure_object(reference, purpose="measurement-probe")

    assert result == reference
    assert events == ["policy:guard-infrastructure:-", "run-state:untrack:measurement-probe"]


def test_tracked_object_can_be_deleted_after_run_labels_are_removed() -> None:
    writer, handler, run_state, _events = harness()
    reference = pod_ref()
    manifest = pod_manifest()
    del manifest["metadata"]["labels"]
    handler.seed(manifest, uid="probe-uid", resource_version="12")
    run_state.track(reference, "measurement-probe")

    writer.delete_guard_infrastructure_object(reference, purpose="measurement-probe")

    assert handler.deleted_targets[0].uid == "probe-uid"
