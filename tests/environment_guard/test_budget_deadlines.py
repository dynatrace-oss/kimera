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

from datetime import timedelta
from typing import Any

import pytest
from kubernetes.client.exceptions import ApiException

from tests.environment_guard.support import load_contract_module
from tests.environment_guard.test_write_classes import (
    FIXED_NOW,
    build_mutation_harness,
    run_owned_manifest,
)


def pod_effects(harness: Any, names: list[str]) -> tuple[list[Any], list[dict[str, Any]]]:
    refs = [harness.ref(api_version="v1", kind="Pod", name=name) for name in names]
    manifests = [run_owned_manifest("Pod", name) for name in names]
    effects = [
        harness.effect(action="create_owned_object", object_ref=ref, body=manifest)
        for ref, manifest in zip(refs, manifests, strict=True)
    ]
    return effects, manifests


def test_composite_operation_respects_the_budget_atomically() -> None:
    harness = build_mutation_harness(budget_units=3)
    denied_error = harness.mutation_module.MutationDeniedError
    effects, _ = pod_effects(
        harness, ["budget-pod-1", "budget-pod-2", "budget-pod-3", "budget-pod-4"]
    )

    with pytest.raises(denied_error):
        harness.writer.begin_operation("mutate_rbac", effects)

    assert harness.budget.remaining == 3
    assert harness.events == ["policy:experiment:mutate_rbac", "budget:reserve-denied:4"]
    assert harness.journal.intents == []
    assert harness.lock.acquire_calls == 0
    assert not any(event.startswith("api:") for event in harness.events)

    release_harness = build_mutation_harness(budget_units=4)
    effects, _ = pod_effects(
        release_harness, ["release-pod-1", "release-pod-2", "release-pod-3", "release-pod-4"]
    )
    operation = release_harness.writer.begin_operation("mutate_rbac", effects)
    operation.abort()

    assert release_harness.budget.remaining == 4
    assert "budget:release:4" in release_harness.events
    assert release_harness.lock.active_operation is False
    assert not any(event.startswith("api:") for event in release_harness.events)


def test_failed_composite_keeps_its_reservation() -> None:
    harness = build_mutation_harness(budget_units=4)
    write_error = harness.mutation_module.MutationWriteError
    effects, _ = pod_effects(
        harness, ["failed-pod-1", "failed-pod-2", "failed-pod-3", "failed-pod-4"]
    )
    harness.transport.fail_create(
        "failed-pod-2", ApiException(status=500, reason="Synthetic server failure")
    )

    operation = harness.writer.begin_operation("mutate_rbac", effects)
    operation.create_owned_object(effects[0])
    with pytest.raises(write_error):
        operation.create_owned_object(effects[1])

    assert harness.budget.remaining == 0
    assert not any(event.startswith("budget:release") for event in harness.events)
    assert "api:create:Pod/failed-pod-3" not in harness.events
    assert "api:create:Pod/failed-pod-4" not in harness.events


def test_cleanup_remains_available_at_zero_budget() -> None:
    harness = build_mutation_harness(budget_units=0)
    manifest = run_owned_manifest("ServiceAccount", "spent-budget-account")
    harness.transport.seed(manifest, uid="spent-budget-account-uid", resource_version="9")
    account_ref = harness.ref(api_version="v1", kind="ServiceAccount", name="spent-budget-account")
    delete_effect = harness.effect(action="delete_owned_object", object_ref=account_ref)

    cleanup = harness.writer.begin_operation("mutate_rbac", [delete_effect], recovery=True)
    cleanup.delete_owned_object(delete_effect)
    cleanup.complete()

    assert harness.budget.remaining == 0
    assert "api:delete:ServiceAccount/spent-budget-account" in harness.events
    assert not any(event.startswith("budget:reserve:") for event in harness.events)

    denied_error = harness.mutation_module.MutationDeniedError
    pod_ref = harness.ref(api_version="v1", kind="Pod", name="new-exploit-pod")
    create_effect = harness.effect(
        action="create_owned_object",
        object_ref=pod_ref,
        body=run_owned_manifest("Pod", pod_ref.name),
    )
    with pytest.raises(denied_error):
        harness.writer.begin_operation("run_probe_pod", [create_effect])
    assert "api:create:Pod/new-exploit-pod" not in harness.events


def test_run_deadline_blocks_new_exploit_mutation() -> None:
    expired = FIXED_NOW - timedelta(seconds=1)
    harness = build_mutation_harness(deadline=expired)
    deadline_error = harness.mutation_module.MutationDeadlineExceededError
    pod_ref = harness.ref(api_version="v1", kind="Pod", name="deadline-pod")
    create_effect = harness.effect(
        action="create_owned_object",
        object_ref=pod_ref,
        body=run_owned_manifest("Pod", pod_ref.name),
    )

    with pytest.raises(deadline_error):
        harness.writer.begin_operation("run_probe_pod", [create_effect])

    assert "api:create:Pod/deadline-pod" not in harness.events
    assert not any(event.startswith("budget:reserve:") for event in harness.events)
    assert harness.journal.intents == []

    manifest = run_owned_manifest("Pod", "deadline-recovery-pod")
    harness.transport.seed(manifest, uid="deadline-recovery-pod-uid", resource_version="10")
    recovery_ref = harness.ref(api_version="v1", kind="Pod", name="deadline-recovery-pod")
    delete_effect = harness.effect(action="delete_owned_object", object_ref=recovery_ref)
    recovery = harness.writer.begin_operation("run_probe_pod", [delete_effect], recovery=True)
    recovery.delete_owned_object(delete_effect)
    recovery.complete()
    assert "api:delete:Pod/deadline-recovery-pod" in harness.events


def test_mid_composite_deadline_expiry_stops_further_writes() -> None:
    deadline = FIXED_NOW + timedelta(seconds=1)
    harness = build_mutation_harness(budget_units=3, deadline=deadline)
    deadline_error = harness.mutation_module.MutationDeadlineExceededError
    denied_error = harness.mutation_module.MutationDeniedError
    effects, _ = pod_effects(harness, ["deadline-pod-1", "deadline-pod-2", "deadline-pod-3"])

    operation = harness.writer.begin_operation("mutate_rbac", effects)
    operation.create_owned_object(effects[0])
    harness.clock.advance(2)
    with pytest.raises(deadline_error):
        operation.create_owned_object(effects[1])
    with pytest.raises((deadline_error, denied_error)):
        operation.create_owned_object(effects[2])

    assert "api:create:Pod/deadline-pod-1" in harness.events
    assert "api:create:Pod/deadline-pod-2" not in harness.events
    assert "api:create:Pod/deadline-pod-3" not in harness.events
    assert harness.lock.recovery_required
    assert harness.events.index("lock:recovery-required") > harness.events.index(
        "api:create:Pod/deadline-pod-1"
    )
    assert not any(event.startswith("budget:release") for event in harness.events)


def test_convergence_timeout_is_not_success() -> None:
    harness = build_mutation_harness()
    cleanup_module = load_contract_module("kimera.container.environment.cleanup_verifier")
    deployment_ref = harness.ref(api_version="apps/v1", kind="Deployment", name="slow-deployment")
    harness.transport.converges = False
    verifier = cleanup_module.CleanupVerifier(
        transport=harness.transport,
        lock=harness.lock,
        journal=harness.journal,
        clock=harness.clock.now,
        convergence_deadline_seconds=1,
    )

    result = verifier.verify(object_refs=[deployment_ref])

    assert result.complete is False
    assert "convergence" in result.failed_checks
    assert harness.lock.deleted is False
    assert harness.lock.phase != "closed"
