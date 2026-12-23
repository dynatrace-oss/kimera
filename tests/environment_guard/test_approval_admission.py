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
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

import kimera.container.environment.runtime_composition as runtime_composition
from kimera.application.config.environment_profile import load_environment_profile
from kimera.container.environment.preflight import PreflightDenied
from kimera.container.environment.runtime_composition import CompositionDeniedError
from kimera.container.mutation.write_handlers import KubernetesWriteHandler
from kimera.domain.mutation import EffectAction, EffectSpec, MutationDeniedError
from kimera.domain.object_ref import ObjectRef, ObjectScope
from tests.environment_guard.approval_support import (
    NONCE_A,
    NONCE_B,
    RUN_ID_B,
    approval_payload,
    artifact_digest,
    compose_runtime,
    delete_runtime_lock,
    environment_state_dir,
    generate_approval_key,
    plant_plain_lock,
    verification_kwargs,
    write_approval_profile,
    write_artifact,
    write_plain_profile,
)
from tests.environment_guard.support import (
    EXTRA_KEY,
    EXTRA_VALUE,
    NAMESPACE,
    USERNAME,
    load_contract_module,
)
from tests.environment_guard.test_run_lock import plant_state_fixture
from tests.test_runtime_composition import FakeCoreApi

ARTIFACT_MODULE = "kimera.container.environment.approval"


class _CloseBeforeAcquire:
    def __init__(self, delegate: Any, core: FakeCoreApi) -> None:
        self.delegate = delegate
        self.core = core
        self.closed = False

    def acquire(self, **kwargs: Any) -> Any:
        if not self.closed:
            self.core.configmaps.pop((self.delegate.namespace, self.delegate.name), None)
            self.closed = True
        return self.delegate.acquire(**kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.delegate, name)


def _profile_and_artifact(
    tmp_path: Path,
    *,
    nonce: str = NONCE_A,
    payload_overrides: dict[str, Any] | None = None,
    profile_families: list[str] | None = None,
    profile_max_operations: int = 10,
) -> tuple[Any, Path, Path]:
    key = generate_approval_key()
    profile_path = write_approval_profile(
        tmp_path,
        [key],
        families=profile_families,
        max_operations=profile_max_operations,
    )
    payload = approval_payload(profile_path, nonce=nonce, **(payload_overrides or {}))
    artifact_path = write_artifact(tmp_path / f"approval-{nonce}.jws", payload, key)
    return key, profile_path, artifact_path


def _network_policy_effect(run_id: Any, index: int) -> EffectSpec:
    name = f"approval-scope-{index}"
    manifest = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": name,
            "namespace": NAMESPACE,
            "labels": {
                "app.kubernetes.io/managed-by": "kimera",
                "kimera.io/run-id": str(run_id),
            },
        },
        "spec": {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": []},
    }
    target = ObjectRef(
        api_version="networking.k8s.io/v1",
        kind="NetworkPolicy",
        name=name,
        namespace=NAMESPACE,
        scope=ObjectScope.NAMESPACED,
    )
    return EffectSpec(action=EffectAction.CREATE_OWNED_OBJECT, target=target, body=manifest)


def test_absent_approval_section_preserves_admission_behavior(tmp_path: Path) -> None:
    profile_path = write_plain_profile(tmp_path)

    runtime, events = compose_runtime(profile_path, FakeCoreApi())

    assert runtime.admission_outcome == "opened"
    assert events == ["inventory", "measurement"]
    assert runtime.session.max_operations == 10


def test_required_approval_missing_fails_closed(tmp_path: Path) -> None:
    _key, profile_path, _artifact_path = _profile_and_artifact(tmp_path)
    core = FakeCoreApi()

    with pytest.raises(CompositionDeniedError, match="missing approval artifact"):
        compose_runtime(profile_path, core)

    assert core.configmaps == {}


def test_required_approval_unreadable_fails_closed(tmp_path: Path) -> None:
    _key, profile_path, _artifact_path = _profile_and_artifact(tmp_path)
    unreadable = tmp_path / "artifact-directory"
    unreadable.mkdir()
    core = FakeCoreApi()

    with pytest.raises(CompositionDeniedError, match="approval artifact"):
        compose_runtime(profile_path, core, approval_path=unreadable)

    assert core.configmaps == {}


def test_no_default_approval_artifact_is_discovered(tmp_path: Path) -> None:
    key, profile_path, _unused = _profile_and_artifact(tmp_path)
    default_looking = tmp_path / "approval.jws"
    write_artifact(default_looking, approval_payload(profile_path), key)
    core = FakeCoreApi()

    with pytest.raises(CompositionDeniedError, match="missing approval artifact"):
        compose_runtime(profile_path, core)

    assert core.configmaps == {}


def test_supplied_artifact_is_inert_without_the_section(tmp_path: Path) -> None:
    profile_path = write_plain_profile(tmp_path)
    unreadable = tmp_path / "artifact-directory"
    unreadable.mkdir()

    runtime, _events = compose_runtime(profile_path, FakeCoreApi(), approval_path=unreadable)

    assert runtime.admission_outcome == "opened"


def test_valid_artifact_never_compensates_other_failures(tmp_path: Path) -> None:
    _key, profile_path, artifact_path = _profile_and_artifact(tmp_path)
    core = FakeCoreApi()

    with pytest.raises(PreflightDenied, match="tenant binding"):
        compose_runtime(profile_path, core, approval_path=artifact_path, tenant_bound=False)

    assert core.configmaps == {}


def test_artifact_for_another_environment_is_unusable(tmp_path: Path) -> None:
    key, profile_path, _valid = _profile_and_artifact(tmp_path)
    other_path = write_approval_profile(
        tmp_path,
        [key],
        max_operations=11,
        name="other-profile.yaml",
    )
    other_artifact = write_artifact(
        tmp_path / "other-approval.jws",
        approval_payload(other_path),
        key,
    )
    core = FakeCoreApi()

    with pytest.raises(CompositionDeniedError, match="profile digest"):
        compose_runtime(profile_path, core, approval_path=other_artifact)

    assert core.configmaps == {}
    assert (
        hashlib.sha256(profile_path.read_bytes()).hexdigest()
        != hashlib.sha256(other_path.read_bytes()).hexdigest()
    )


def test_plain_lock_state_pair_is_rejected_for_approval_profile(tmp_path: Path) -> None:
    _key, profile_path, _artifact_path = _profile_and_artifact(tmp_path)
    digest = hashlib.sha256(profile_path.read_bytes()).hexdigest()
    core = FakeCoreApi()
    plant_plain_lock(core, digest)
    plant_state_fixture(tmp_path / "state", "active_run", digest)

    with pytest.raises(CompositionDeniedError, match="approval"):
        compose_runtime(profile_path, core)


def test_close_before_create_leaves_no_joinable_plain_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _key, profile_path, artifact_path = _profile_and_artifact(tmp_path)
    core = FakeCoreApi()
    first, _events = compose_runtime(profile_path, core, approval_path=artifact_path)
    artifact_path.unlink()
    real_lock_store = runtime_composition.LockStore

    def closing_lock_store(*args: Any, **kwargs: Any) -> _CloseBeforeAcquire:
        return _CloseBeforeAcquire(real_lock_store(*args, **kwargs), core)

    assert first.admission_outcome == "opened"
    monkeypatch.setattr(runtime_composition, "LockStore", closing_lock_store)
    with pytest.raises(CompositionDeniedError):
        compose_runtime(profile_path, core, run_id=RUN_ID_B)
    monkeypatch.undo()

    assert core.configmaps == {}
    with pytest.raises(CompositionDeniedError):
        compose_runtime(profile_path, core, run_id=RUN_ID_B)


def test_join_does_not_re_evaluate_the_artifact(tmp_path: Path) -> None:
    _key, profile_path, artifact_path = _profile_and_artifact(tmp_path)
    core = FakeCoreApi()
    first, _events = compose_runtime(profile_path, core, approval_path=artifact_path)
    artifact_path.unlink()

    second, join_events = compose_runtime(profile_path, core, run_id=RUN_ID_B)

    assert first.admission_outcome == "opened"
    assert second.admission_outcome == "joined"
    assert second.session.run_id == first.session.run_id
    assert join_events == []


def test_expired_artifact_does_not_block_a_join(tmp_path: Path) -> None:
    key = generate_approval_key()
    profile_path = write_approval_profile(tmp_path, [key])
    payload = approval_payload(
        profile_path,
        not_before="2026-06-01T11:00:00Z",
        expires_at="2026-06-01T12:05:00Z",
    )
    artifact_path = write_artifact(tmp_path / "approval.jws", payload, key)
    core = FakeCoreApi()
    first, _events = compose_runtime(profile_path, core, approval_path=artifact_path)
    artifact_path.unlink()

    expired_join_time = datetime(2026, 6, 1, 12, 6, tzinfo=UTC)
    second, _events = compose_runtime(
        profile_path,
        core,
        run_id=RUN_ID_B,
        clock=expired_join_time,
    )

    assert first.admission_outcome == "opened"
    assert second.admission_outcome == "joined"


def test_signing_key_destruction_does_not_block_a_join(tmp_path: Path) -> None:
    key, profile_path, artifact_path = _profile_and_artifact(tmp_path)
    core = FakeCoreApi()
    first, _events = compose_runtime(profile_path, core, approval_path=artifact_path)
    artifact_path.unlink()
    del key

    second, _events = compose_runtime(profile_path, core, run_id=RUN_ID_B)

    assert first.admission_outcome == "opened"
    assert second.admission_outcome == "joined"


def test_family_outside_payload_scope_is_denied(tmp_path: Path) -> None:
    _key, profile_path, artifact_path = _profile_and_artifact(
        tmp_path,
        payload_overrides={"families": ["mutate_deployment"]},
    )
    runtime, _events = compose_runtime(profile_path, FakeCoreApi(), approval_path=artifact_path)

    with pytest.raises(MutationDeniedError, match="mutation family"):
        runtime.writer.begin_operation("mutate_rbac", [])


def test_payload_budget_replaces_the_profile_ceiling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _key, profile_path, artifact_path = _profile_and_artifact(
        tmp_path,
        payload_overrides={"max_operations": 2},
        profile_max_operations=10,
    )
    runtime, _events = compose_runtime(profile_path, FakeCoreApi(), approval_path=artifact_path)

    def fake_create(self: Any, effect: EffectSpec) -> ObjectRef:
        del self
        return effect.target.model_copy(update={"uid": str(uuid4()), "resource_version": "1"})

    monkeypatch.setattr(KubernetesWriteHandler, "create_owned_object", fake_create)
    for index in (1, 2):
        effect = _network_policy_effect(runtime.session.run_id, index)
        operation = runtime.writer.begin_operation("mutate_network_policy", [effect])
        operation.create_owned_object(effect)
        operation.complete()

    blocked = _network_policy_effect(runtime.session.run_id, 3)
    with pytest.raises(MutationDeniedError, match="budget"):
        runtime.writer.begin_operation("mutate_network_policy", [blocked])

    cleanup = runtime.writer.begin_operation(
        "mutate_network_policy",
        [_network_policy_effect(runtime.session.run_id, 4)],
        recovery=True,
    )
    cleanup.abort()


def test_reused_nonce_cannot_open_a_second_run(tmp_path: Path) -> None:
    _key, profile_path, artifact_path = _profile_and_artifact(tmp_path)
    core = FakeCoreApi()
    first, _events = compose_runtime(profile_path, core, approval_path=artifact_path)
    delete_runtime_lock(core)

    with pytest.raises(CompositionDeniedError, match="nonce"):
        compose_runtime(profile_path, core, approval_path=artifact_path, run_id=RUN_ID_B)

    assert first.admission_outcome == "opened"
    assert core.configmaps == {}


def test_distinct_nonce_opens_a_new_run(tmp_path: Path) -> None:
    key, profile_path, first_artifact = _profile_and_artifact(tmp_path)
    core = FakeCoreApi()
    first, _events = compose_runtime(profile_path, core, approval_path=first_artifact)
    delete_runtime_lock(core)
    second_artifact = write_artifact(
        tmp_path / "approval-second.jws",
        approval_payload(profile_path, nonce=NONCE_B),
        key,
    )

    second, _events = compose_runtime(
        profile_path,
        core,
        approval_path=second_artifact,
        run_id=RUN_ID_B,
    )

    assert first.admission_outcome == "opened"
    assert second.admission_outcome == "opened"
    assert second.session.run_id == RUN_ID_B


def test_local_evidence_records_the_binding(tmp_path: Path) -> None:
    key, profile_path, artifact_path = _profile_and_artifact(tmp_path)
    runtime, _events = compose_runtime(profile_path, FakeCoreApi(), approval_path=artifact_path)
    profile = load_environment_profile(profile_path, admission="experiment")
    run_path = environment_state_dir(profile) / "run.json"
    run_document = json.loads(run_path.read_text(encoding="utf-8"))

    assert run_document["approval_evidence"] == {
        "artifact_digest": artifact_digest(artifact_path),
        "nonce": NONCE_A,
        "key_fingerprint": key.fingerprint,
        "not_before": "2026-06-01T11:00:00Z",
        "expires_at": "2026-06-01T13:00:00Z",
    }
    assert run_document["approval_scope"] == {
        "families": ["mutate_deployment", "mutate_network_policy"],
        "max_operations": 2,
    }
    assert runtime.session.max_operations == 2


def test_lock_carries_only_the_digest(tmp_path: Path) -> None:
    key, profile_path, artifact_path = _profile_and_artifact(tmp_path)
    core = FakeCoreApi()
    compose_runtime(profile_path, core, approval_path=artifact_path)
    lock = next(iter(core.configmaps.values()))
    serialized = json.dumps(lock.data, sort_keys=True)

    assert lock.data["approval_digest"] == artifact_digest(artifact_path)
    forbidden = (
        NONCE_A,
        USERNAME,
        EXTRA_KEY,
        EXTRA_VALUE,
        key.public_key_b64,
        key.fingerprint,
        artifact_path.read_text(encoding="ascii"),
        "mutate_deployment",
    )
    for content in forbidden:
        assert content not in serialized
    assert set(lock.data) == {
        "run_id",
        "phase",
        "profile_digest",
        "active_operation_id",
        "deadline_expiry",
        "schema_version",
        "approval_digest",
    }


def test_denial_reports_the_dimension_without_content(tmp_path: Path) -> None:
    _key, profile_path, artifact_path = _profile_and_artifact(
        tmp_path,
        payload_overrides={"max_operations": 11},
    )

    with pytest.raises(CompositionDeniedError) as denial:
        compose_runtime(profile_path, FakeCoreApi(), approval_path=artifact_path)

    message = str(denial.value)
    assert "budget" in message
    assert NONCE_A not in message
    assert artifact_path.read_text(encoding="ascii") not in message
    assert json.dumps(approval_payload(profile_path), sort_keys=True) not in message


def test_removed_key_denies_new_openings_only(tmp_path: Path) -> None:
    artifact_module = load_contract_module(ARTIFACT_MODULE)
    removed = generate_approval_key()
    trusted = generate_approval_key()
    profile_path = write_approval_profile(tmp_path, [trusted])
    artifact_path = write_artifact(
        tmp_path / "approval.jws",
        approval_payload(profile_path),
        removed,
    )
    kwargs = verification_kwargs(profile_path, trusted)

    with pytest.raises(artifact_module.ApprovalVerificationError, match="key"):
        artifact_module.verify_approval_artifact(artifact_path, **kwargs)
