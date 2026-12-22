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
from datetime import UTC, datetime, timedelta
from typing import Any

from kubernetes.client.exceptions import ApiException

from tests.environment_guard.support import NAMESPACE, RUN_ID, load_contract_module

FIXED_NOW = datetime(2027, 1, 1, tzinfo=UTC)
DEFAULT_FAMILIES = {
    "mutate_deployment",
    "mutate_network_policy",
    "mutate_rbac",
    "mutate_namespace",
    "run_probe_pod",
}
MANAGED_BY_LABEL = "app.kubernetes.io/managed-by"
RUN_ID_LABEL = "kimera.io/run-id"


class ManualClock:
    def __init__(self) -> None:
        self.current = FIXED_NOW

    def now(self) -> datetime:
        return self.current

    def advance(self, seconds: int) -> None:
        self.current += timedelta(seconds=seconds)


class FakeSession:
    def __init__(
        self,
        *,
        mutation_families: set[str] | None = None,
        phase: str = "open",
        deadline: datetime | None = None,
        run_id: str = RUN_ID,
    ) -> None:
        self.run_id = run_id
        self.namespace = NAMESPACE
        self.mutation_families = frozenset(mutation_families or DEFAULT_FAMILIES)
        self.phase = phase
        self.run_deadline = deadline or FIXED_NOW + timedelta(seconds=60)
        self.deadline = self.run_deadline


class FakePolicy:
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def authorize(
        self, write_class: str, family: str | None = None, recovery: bool = False
    ) -> None:
        del recovery
        self.events.append(f"policy:{write_class}:{family or '-'}")

    def authorize_family(self, family: str, recovery: bool = False) -> None:
        write_class = "recovery" if recovery else "experiment"
        self.authorize(write_class, family, recovery)

    def authorize_guard_infrastructure(self) -> None:
        self.authorize("guard-infrastructure")


class FakeBudget:
    def __init__(self, events: list[str], remaining: int) -> None:
        self.events = events
        self.remaining = remaining

    def reserve(self, count: int) -> bool:
        if count > self.remaining:
            self.events.append(f"budget:reserve-denied:{count}")
            return False
        self.remaining -= count
        self.events.append(f"budget:reserve:{count}")
        return True

    def release(self, count: int) -> None:
        self.remaining += count
        self.events.append(f"budget:release:{count}")


class FakeJournal:
    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.intents: list[dict[str, Any]] = []
        self.applied: list[str] = []
        self.failed: list[str] = []
        self._counter = 100

    def record_intent(
        self, effect: Any, operation_class: str, cleanup_of: str | None = None
    ) -> str:
        self._counter += 1
        operation_id = f"00000000-0000-0000-0000-{self._counter:012d}"
        self.intents.append(
            {
                "operation_id": operation_id,
                "effect": effect,
                "operation_class": operation_class,
                "cleanup_of": cleanup_of,
            }
        )
        self.events.append("journal:intent")
        return operation_id

    def record_applied(self, operation_id: str, object_ref: Any = None) -> None:
        del object_ref
        self.applied.append(operation_id)
        self.events.append("journal:applied")

    def record_failed(self, operation_id: str, reason: str) -> None:
        del reason
        self.failed.append(operation_id)
        self.events.append("journal:failed")


class FakeLock:
    def __init__(self, events: list[str], phase: str) -> None:
        self.events = events
        self.phase = phase
        self.active_operation = False
        self.recovery_required = False
        self.deleted = False
        self.acquire_calls = 0

    def acquire_active_operation(self, operation_id: str = "") -> bool:
        del operation_id
        self.acquire_calls += 1
        self.events.append("lock:acquire")
        if self.active_operation:
            return False
        self.active_operation = True
        return True

    def release_active_operation(self, operation_id: str = "") -> None:
        del operation_id
        self.active_operation = False
        self.events.append("lock:release")

    def mark_recovery_required(self, reason: str) -> None:
        del reason
        self.phase = "recovery-required"
        self.recovery_required = True
        self.events.append("lock:recovery-required")

    def transition(self, phase: str, reason: str = "") -> None:
        if phase == "recovery-required":
            self.mark_recovery_required(reason)
        else:
            self.phase = phase
            self.events.append(f"lock:{phase}")

    def delete(self) -> None:
        self.deleted = True
        self.events.append("lock:delete")


class FakeRunState:
    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.tracked: list[tuple[Any, str]] = []

    def track_guard_object(self, object_ref: Any, purpose: str) -> None:
        self.tracked.append((object_ref, purpose))
        self.events.append(f"run-state:track:{purpose}")


class FakeTransport:
    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.objects: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.created_manifests: list[dict[str, Any]] = []
        self.failed_creates: dict[str, Exception] = {}
        self.converges = True
        self._uid_counter = 200

    def seed(self, manifest: dict[str, Any], *, uid: str, resource_version: str) -> None:
        stored = deepcopy(manifest)
        metadata = stored.setdefault("metadata", {})
        metadata["uid"] = uid
        metadata["resourceVersion"] = resource_version
        self.objects[self._manifest_key(stored)] = stored

    def fail_create(self, name: str, error: Exception) -> None:
        self.failed_creates[name] = error

    def get_object(self, object_ref: Any) -> dict[str, Any] | None:
        key = self._ref_key(object_ref)
        stored = self.objects.get(key)
        return deepcopy(stored) if stored is not None else None

    def create_object(self, manifest: dict[str, Any]) -> dict[str, Any]:
        metadata = manifest.get("metadata", {})
        name = str(metadata.get("name", ""))
        kind = str(manifest.get("kind", ""))
        self.events.append(f"api:create:{kind}/{name}")
        self.created_manifests.append(deepcopy(manifest))
        if name in self.failed_creates:
            raise self.failed_creates[name]
        key = self._manifest_key(manifest)
        if key in self.objects:
            raise ApiException(status=409, reason="Conflict")
        stored = deepcopy(manifest)
        self._uid_counter += 1
        stored_metadata = stored.setdefault("metadata", {})
        stored_metadata.setdefault("uid", f"00000000-0000-0000-0000-{self._uid_counter:012d}")
        stored_metadata.setdefault("resourceVersion", str(self._uid_counter))
        self.objects[key] = stored
        return deepcopy(stored)

    def create_owned_object(self, effect: Any) -> Any:
        created = self.create_object(effect.body)
        metadata = created.get("metadata", {})
        return effect.target.model_copy(
            update={
                "uid": metadata.get("uid"),
                "resource_version": metadata.get("resourceVersion"),
            }
        )

    def delete_owned_object(self, effect: Any) -> Any:
        self.delete_object(effect.target)
        return effect.target

    def patch_deployment(self, effect: Any) -> Any:
        self._patch_deployment(effect.target.name, effect.patch)
        return effect.target

    def patch_namespace_labels(self, effect: Any) -> Any:
        self._patch_namespace_labels(effect.patch)
        return effect.target

    def delete_object(self, object_ref: Any) -> None:
        key = self._ref_key(object_ref)
        self.events.append(f"api:delete:{key[0]}/{key[2]}")
        self.objects.pop(key, None)

    def _patch_deployment(self, name: str, patch: tuple[dict[str, Any], ...]) -> None:
        del patch
        self.events.append(f"api:patch-deployment:{name}")

    def _patch_namespace_labels(self, patch: tuple[dict[str, Any], ...]) -> None:
        del patch
        self.events.append("api:patch-namespace-labels")

    def replace_object(self, manifest: dict[str, Any]) -> None:
        self.events.append(f"api:replace:{manifest.get('kind', '')}")

    def wait_for_convergence(self, object_ref: Any, deadline_seconds: int) -> bool:
        del object_ref, deadline_seconds
        self.events.append("api:wait-convergence")
        return self.converges

    def _manifest_key(self, manifest: dict[str, Any]) -> tuple[str, str, str]:
        metadata = manifest.get("metadata", {})
        return (
            str(manifest.get("kind", "")),
            str(metadata.get("namespace", "")),
            str(metadata.get("name", "")),
        )

    def _ref_key(self, object_ref: Any) -> tuple[str, str, str]:
        if isinstance(object_ref, dict):
            return (
                str(object_ref.get("kind", "")),
                str(object_ref.get("namespace", "") or ""),
                str(object_ref.get("name", "")),
            )
        return (
            str(getattr(object_ref, "kind", "")),
            str(getattr(object_ref, "namespace", "") or ""),
            str(getattr(object_ref, "name", "")),
        )


class MutationHarness:
    def __init__(
        self,
        *,
        budget_units: int = 10,
        families: set[str] | None = None,
        phase: str = "open",
        deadline: datetime | None = None,
    ) -> None:
        self.object_module = load_contract_module("kimera.domain.object_ref")
        self.mutation_module = load_contract_module("kimera.domain.mutation")
        writer_module = load_contract_module("kimera.container.mutation.guarded_writer")
        self.events: list[str] = []
        self.clock = ManualClock()
        self.session = FakeSession(mutation_families=families, phase=phase, deadline=deadline)
        self.policy = FakePolicy(self.events)
        self.budget = FakeBudget(self.events, budget_units)
        self.journal = FakeJournal(self.events)
        self.lock = FakeLock(self.events, phase)
        self.run_state = FakeRunState(self.events)
        self.transport = FakeTransport(self.events)
        self.writer = writer_module.GuardedMutationWriter(
            session=self.session,
            journal_store=self.journal,
            write_handler=self.transport,
            lock_store=self.lock,
            budget=self.budget,
            policy=self.policy,
            run_state=self.run_state,
            clock=self.clock.now,
        )

    def ref(
        self,
        *,
        api_version: str,
        kind: str,
        name: str,
        namespace: str | None = NAMESPACE,
        scope: str = "namespaced",
    ) -> Any:
        return self.object_module.ObjectRef(
            api_version=api_version,
            kind=kind,
            name=name,
            namespace=namespace,
            scope=scope,
        )

    def effect(
        self,
        *,
        action: str,
        object_ref: Any,
        body: dict[str, Any] | None = None,
        patch: tuple[dict[str, Any], ...] = (),
        cleanup_of: str | None = None,
    ) -> Any:
        return self.mutation_module.EffectSpec(
            action=action,
            target=object_ref,
            body=body,
            patch=patch,
            cleanup_of=cleanup_of,
        )


def build_mutation_harness(
    *,
    budget_units: int = 10,
    families: set[str] | None = None,
    phase: str = "open",
    deadline: datetime | None = None,
) -> MutationHarness:
    return MutationHarness(
        budget_units=budget_units,
        families=families,
        phase=phase,
        deadline=deadline,
    )


def run_owned_manifest(
    kind: str,
    name: str,
    *,
    api_version: str = "v1",
    run_id: str = RUN_ID,
    namespace: str | None = NAMESPACE,
) -> dict[str, Any]:
    metadata: dict[str, Any] = {
        "name": name,
        "labels": {MANAGED_BY_LABEL: "kimera", RUN_ID_LABEL: run_id},
    }
    if namespace is not None:
        metadata["namespace"] = namespace
    return {"apiVersion": api_version, "kind": kind, "metadata": metadata}


def test_measurement_probe_creation_is_guard_infrastructure() -> None:
    harness = build_mutation_harness()
    manifest = run_owned_manifest("Pod", "measurement-probe-baseline")

    result = harness.writer.create_guard_infrastructure_object(
        manifest, purpose="measurement-probe"
    )

    assert result is not None
    assert harness.budget.remaining == 10
    assert harness.journal.intents == []
    assert harness.lock.acquire_calls == 0
    assert harness.events == [
        "policy:guard-infrastructure:-",
        "api:create:Pod/measurement-probe-baseline",
        "run-state:track:measurement-probe",
    ]


def test_post_cleanup_measurement_probes_work_after_deadline_expiry() -> None:
    expired = FIXED_NOW - timedelta(seconds=1)
    harness = build_mutation_harness(phase="recovery-required", deadline=expired)
    manifest = run_owned_manifest("Pod", "measurement-probe-verification")

    result = harness.writer.create_guard_infrastructure_object(
        manifest, purpose="measurement-probe"
    )

    assert result is not None
    assert harness.budget.remaining == 10
    assert harness.journal.intents == []
    assert harness.events[:2] == [
        "policy:guard-infrastructure:-",
        "api:create:Pod/measurement-probe-verification",
    ]


def test_validation_probe_pod_is_an_experiment_mutation() -> None:
    harness = build_mutation_harness(budget_units=1)
    manifest = run_owned_manifest("Pod", "validation-probe")
    pod_ref = harness.ref(api_version="v1", kind="Pod", name="validation-probe")
    effect = harness.effect(action="create_owned_object", object_ref=pod_ref, body=manifest)

    operation = harness.writer.begin_operation("run_probe_pod", [effect])
    operation.create_owned_object(effect)
    operation.complete()

    assert harness.budget.remaining == 0
    assert len(harness.journal.intents) == 1
    assert harness.journal.intents[0]["operation_class"] == "experiment"
    assert harness.events == [
        "policy:experiment:run_probe_pod",
        "budget:reserve:1",
        "lock:acquire",
        "journal:intent",
        "api:create:Pod/validation-probe",
        "journal:applied",
        "lock:release",
    ]


def test_cleanup_deletion_is_a_recovery_write() -> None:
    harness = build_mutation_harness(budget_units=0)
    manifest = run_owned_manifest(
        "NetworkPolicy",
        "experiment-policy",
        api_version="networking.k8s.io/v1",
    )
    harness.transport.seed(manifest, uid="run-owned-policy-uid", resource_version="7")
    policy_ref = harness.ref(
        api_version="networking.k8s.io/v1",
        kind="NetworkPolicy",
        name="experiment-policy",
    )
    original_operation = "00000000-0000-0000-0000-000000000099"
    effect = harness.effect(
        action="delete_owned_object",
        object_ref=policy_ref,
        cleanup_of=original_operation,
    )

    operation = harness.writer.begin_operation("mutate_network_policy", [effect], recovery=True)
    operation.delete_owned_object(effect)
    operation.complete()

    assert harness.budget.remaining == 0
    assert len(harness.journal.intents) == 1
    intent = harness.journal.intents[0]
    assert intent["operation_class"] == "recovery"
    assert (
        str(intent["cleanup_of"]) == original_operation
        or str(getattr(intent["effect"], "cleanup_of", None)) == original_operation
    )
    assert harness.events == [
        "policy:recovery:mutate_network_policy",
        "lock:acquire",
        "journal:intent",
        "api:delete:NetworkPolicy/experiment-policy",
        "journal:applied",
        "lock:release",
    ]
