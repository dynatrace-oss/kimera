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
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from uuid import UUID, uuid5

from tests.environment_guard.support import NAMESPACE, RUN_ID, load_contract_module
from tests.environment_guard.test_write_classes import (
    MANAGED_BY_LABEL,
    RUN_ID_LABEL,
    FakeBudget,
    FakePolicy,
    FakeRunState,
    ManualClock,
)

REPO_ROOT = Path(__file__).parents[2]
INPUT_FIXTURES = REPO_ROOT / "tests" / "fixtures" / "environment_guard" / "journal"
EXPECTED_V1_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "journal" / "migration-v1-to-v3.json"
EXPECTED_V2_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "journal" / "migration-v2-to-v3.json"
RUN_UUID = UUID(RUN_ID)
V1_ID_NAMESPACE = UUID("3f7a6e5c-4d4a-4c9e-9f6d-000000000000")
V2_RUN_ID = "00000000-0000-4000-8000-000000000201"
V2_DEPLOYMENT_OP_ID = "00000000-0000-4000-8000-000000000202"
V2_AGGREGATE_OP_ID = "00000000-0000-4000-8000-000000000203"
V2_FAILED_OP_ID = "00000000-0000-4000-8000-000000000204"


class _OpenLock:
    def __init__(self) -> None:
        self.active_operation_id: str | None = None

    def acquire_active_operation(self, operation_id: str) -> bool:
        if self.active_operation_id is not None:
            return False
        self.active_operation_id = operation_id
        return True

    def release_active_operation(self, operation_id: str) -> None:
        if self.active_operation_id == operation_id:
            self.active_operation_id = None


class _RecordingWriteHandler:
    def __init__(self, journal_path: Path) -> None:
        self.journal_path = journal_path
        self.calls: list[tuple[str, Any]] = []
        self.snapshots: list[dict[str, Any]] = []
        self._create_count = 0

    def create_owned_object(self, *args: Any, **kwargs: Any) -> Any:
        target = self._record("create_owned_object", args, kwargs)
        self._create_count += 1
        return target.model_copy(
            update={
                "uid": f"00000000-0000-0000-0000-{self._create_count:012d}",
                "resource_version": str(100 + self._create_count),
            }
        )

    def patch_deployment(self, *args: Any, **kwargs: Any) -> Any:
        return self._record("patch_deployment", args, kwargs)

    def patch_namespace_labels(self, *args: Any, **kwargs: Any) -> Any:
        return self._record("patch_namespace_labels", args, kwargs)

    def delete_owned_object(self, *args: Any, **kwargs: Any) -> Any:
        return self._record("delete_owned_object", args, kwargs)

    def _record(self, method: str, args: tuple[Any, ...], kwargs: dict[str, Any]) -> Any:
        target = _target_from_handler_call(args, kwargs)
        self.calls.append((method, target))
        self.snapshots.append(json.loads(self.journal_path.read_text(encoding="utf-8")))
        return target


def _target_from_handler_call(args: tuple[Any, ...], kwargs: dict[str, Any]) -> Any:
    value = args[0] if args else kwargs.get("effect", kwargs.get("target"))
    return getattr(value, "target", value)


def _object_ref(
    api_version: str,
    kind: str,
    name: str,
    *,
    scope: str = "namespaced",
    uid: str | None = None,
    resource_version: str | None = None,
) -> Any:
    object_ref_module = load_contract_module("kimera.domain.object_ref")
    scope_value = (
        object_ref_module.ObjectScope.CLUSTER
        if scope == "cluster"
        else object_ref_module.ObjectScope.NAMESPACED
    )
    return object_ref_module.ObjectRef(
        api_version=api_version,
        kind=kind,
        name=name,
        namespace=None if scope == "cluster" else NAMESPACE,
        scope=scope_value,
        uid=uid,
        resource_version=resource_version,
    )


def _create_body(target: Any) -> dict[str, Any]:
    metadata: dict[str, Any] = {
        "name": target.name,
        "labels": {MANAGED_BY_LABEL: "kimera", RUN_ID_LABEL: RUN_ID},
    }
    if target.namespace is not None:
        metadata["namespace"] = target.namespace
    return {"apiVersion": target.api_version, "kind": target.kind, "metadata": metadata}


def _effect(
    action: str,
    target: Any,
    *,
    patch: object | None = None,
    cleanup_of: UUID | None = None,
) -> Any:
    mutation_module = load_contract_module("kimera.domain.mutation")
    values: dict[str, Any] = {"action": action, "target": target}
    if action == "create_owned_object":
        values["body"] = _create_body(target)
    if patch is not None:
        values["patch"] = patch
    if cleanup_of is not None:
        values["cleanup_of"] = cleanup_of
    return mutation_module.EffectSpec(**values)


def _writer(tmp_path: Path) -> tuple[Any, Any, _RecordingWriteHandler, Path]:
    journal_module = load_contract_module("kimera.container.core.journal")
    writer_module = load_contract_module("kimera.container.mutation.guarded_writer")
    journal_path = tmp_path / "journal-v3.json"
    store = journal_module.JournalStore(path=journal_path)
    store.begin_run(namespace=NAMESPACE, run_id=RUN_UUID)
    handler = _RecordingWriteHandler(journal_path)
    clock = ManualClock()
    session = SimpleNamespace(
        run_id=RUN_UUID,
        namespace=NAMESPACE,
        mutation_families=frozenset(
            {"mutate_deployment", "mutate_network_policy", "mutate_rbac", "mutate_namespace"}
        ),
        max_operations=10,
        phase="open",
        run_deadline=clock.current.replace(year=clock.current.year + 1),
        deadline=clock.current.replace(year=clock.current.year + 1),
    )
    events: list[str] = []
    writer = writer_module.GuardedMutationWriter(
        session=session,
        journal_store=store,
        write_handler=handler,
        lock_store=_OpenLock(),
        budget=FakeBudget(events, 10),
        policy=FakePolicy(events),
        run_state=FakeRunState(events),
        clock=clock.now,
    )
    return writer, store, handler, journal_path


def _journal_data(path: Path) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))


def _assert_new_operation_ref(ref: dict[str, Any]) -> None:
    assert ref["api_version"]
    assert ref["kind"]
    assert ref["name"]
    if ref["scope"] == "cluster":
        assert ref["namespace"] is None
    else:
        assert ref["scope"] == "namespaced"
        assert ref["namespace"] == NAMESPACE


def _rbac_effects() -> tuple[Any, Any, Any, Any]:
    service_account = _object_ref("v1", "ServiceAccount", "example-run-service-account")
    role = _object_ref("rbac.authorization.k8s.io/v1", "Role", "example-run-role")
    role_binding = _object_ref(
        "rbac.authorization.k8s.io/v1", "RoleBinding", "example-run-role-binding"
    )
    deployment = _object_ref(
        "apps/v1",
        "Deployment",
        "example-deployment",
        uid="00000000-0000-0000-0000-000000000401",
        resource_version="40",
    )
    patch = [
        {
            "op": "replace",
            "path": "/spec/template/spec/serviceAccountName",
            "value": "example-run-service-account",
        }
    ]
    return (
        _effect("create_owned_object", service_account),
        _effect("create_owned_object", role),
        _effect("create_owned_object", role_binding),
        _effect("patch_deployment", deployment, patch=patch),
    )


def _copy_fixture(name: str, tmp_path: Path) -> Path:
    source = tmp_path / name
    source.write_bytes((INPUT_FIXTURES / name).read_bytes())
    return source


def _migrate_once(migrations: Any, source: Path, target: Path) -> Any:
    return migrations.migrate_journal_file(source_path=source, target_path=target)


def _expected_fixture(path: Path) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))


def _operations_by_id(document: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {operation["operation_id"]: operation for operation in document["operations"]}


def _v1_operation_id(raw_operation: dict[str, str]) -> UUID:
    key = ":".join(
        raw_operation.get(field, "")
        for field in ("action", "exploit_type", "service", "namespace", "timestamp")
    )
    return uuid5(V1_ID_NAMESPACE, key)


def test_composite_rbac_mutation_records_each_object(tmp_path: Path) -> None:
    writer, _store, _handler, journal_path = _writer(tmp_path)
    service_account, role, role_binding, deployment = _rbac_effects()

    operation = writer.begin_operation(
        "mutate_rbac",
        (
            service_account,
            role,
            role_binding,
            deployment,
        ),
    )
    operation.create_owned_object(service_account)
    operation.create_owned_object(role)
    operation.create_owned_object(role_binding)
    operation.patch_deployment(deployment)
    operation.complete()

    operations = _journal_data(journal_path)["operations"]
    assert len(operations) == 4
    object_identities = {
        (
            operation_record["target"]["api_version"],
            operation_record["target"]["kind"],
            operation_record["target"]["name"],
            operation_record["target"]["namespace"],
        )
        for operation_record in operations
    }
    assert len(object_identities) == 4
    for operation_record in operations:
        _assert_new_operation_ref(operation_record["target"])
        assert operation_record["operation_class"] == "experiment"
        assert operation_record["cleanup_of"] is None
        assert operation_record["state"] == "applied"


def test_created_object_identity_is_completed_after_creation(tmp_path: Path) -> None:
    writer, _store, _handler, journal_path = _writer(tmp_path)
    target = _object_ref("networking.k8s.io/v1", "NetworkPolicy", "example-policy")
    create = _effect("create_owned_object", target)

    operation = writer.begin_operation("mutate_network_policy", (create,))
    operation.create_owned_object(create)
    operation.complete()

    created = _journal_data(journal_path)["operations"][0]
    assert created["target"]["uid"] == "00000000-0000-0000-0000-000000000001"
    assert created["target"]["resource_version"] == "101"
    assert created["state"] == "applied"

    completed_target = target.model_copy(
        update={
            "uid": "00000000-0000-0000-0000-000000000001",
            "resource_version": "101",
        }
    )
    cleanup = _effect(
        "delete_owned_object",
        completed_target,
        cleanup_of=UUID(created["operation_id"]),
    )
    cleanup_operation = writer.begin_operation("mutate_network_policy", (cleanup,), recovery=True)
    cleanup_operation.delete_owned_object(cleanup)
    cleanup_operation.complete()

    operations = _journal_data(journal_path)["operations"]
    assert len(operations) == 2
    experiment, recovery = operations
    assert experiment["operation_class"] == "experiment"
    assert experiment["cleanup_of"] is None
    assert recovery["operation_class"] == "recovery"
    assert recovery["cleanup_of"] == experiment["operation_id"]
    assert recovery["target"]["uid"] == "00000000-0000-0000-0000-000000000001"
    assert recovery["target"]["resource_version"] == "101"


def test_namespace_patch_operation_has_a_null_namespace_reference(tmp_path: Path) -> None:
    writer, _store, _handler, journal_path = _writer(tmp_path)
    target = _object_ref("v1", "Namespace", NAMESPACE, scope="cluster")
    patch = [
        {
            "op": "replace",
            "path": "/metadata/labels/pod-security.kubernetes.io~1enforce",
            "value": "restricted",
        }
    ]
    namespace_patch = _effect("patch_namespace_labels", target, patch=patch)

    operation = writer.begin_operation("mutate_namespace", (namespace_patch,))
    operation.patch_namespace_labels(namespace_patch)
    operation.complete()

    operation_record = _journal_data(journal_path)["operations"][0]
    ref = operation_record["target"]
    assert ref["api_version"] == "v1"
    assert ref["kind"] == "Namespace"
    assert ref["name"] == NAMESPACE
    assert ref["namespace"] is None
    assert ref["scope"] == "cluster"
    _assert_new_operation_ref(ref)


def test_intent_is_durable_before_the_write(tmp_path: Path) -> None:
    writer, _store, handler, journal_path = _writer(tmp_path)
    target = _object_ref(
        "apps/v1",
        "Deployment",
        "example-deployment",
        uid="00000000-0000-0000-0000-000000000401",
        resource_version="40",
    )
    patch = [
        {
            "op": "replace",
            "path": "/spec/template/spec/containers/0/securityContext",
            "value": {"runAsNonRoot": False},
        }
    ]
    deployment_patch = _effect("patch_deployment", target, patch=patch)

    operation = writer.begin_operation("mutate_deployment", (deployment_patch,))
    operation.patch_deployment(deployment_patch)
    operation.complete()

    assert [call[0] for call in handler.calls] == ["patch_deployment"]
    assert len(handler.snapshots) == 1
    snapshot_operations = handler.snapshots[0]["operations"]
    assert len(snapshot_operations) == 1
    intent = snapshot_operations[0]
    assert intent["state"] == "in_progress"
    assert intent["operation_class"] == "experiment"
    assert intent["target"]["kind"] == "Deployment"
    assert intent["target"]["name"] == "example-deployment"
    assert not {"patch", "spec", "body", "object"}.intersection(intent)


def test_uncertain_write_is_reconciled_by_observation(tmp_path: Path) -> None:
    writer, store, handler, journal_path = _writer(tmp_path)
    recovery_module = load_contract_module("kimera.container.environment.recovery")
    created_target = _object_ref("networking.k8s.io/v1", "NetworkPolicy", "example-policy")
    patched_target = _object_ref(
        "apps/v1",
        "Deployment",
        "example-deployment",
        uid="00000000-0000-0000-0000-000000000401",
        resource_version="40",
    )
    create = _effect("create_owned_object", created_target)
    patch = _effect("patch_deployment", patched_target, patch=[])

    writer.begin_operation("mutate_rbac", (create, patch))
    handler.create_owned_object(create)
    handler.patch_deployment(patch)

    before = _journal_data(journal_path)["operations"]
    observed_id = before[0]["operation_id"]
    unknown_id = before[1]["operation_id"]
    observed_refs = []

    def observer(operation: Any) -> Any:
        observed_refs.append(operation.target)
        if str(operation.operation_id) == observed_id:
            return recovery_module.ObservationOutcome.OBSERVED
        return recovery_module.ObservationOutcome.UNKNOWN

    result = recovery_module.reconcile_in_progress_operations(
        journal_store=store,
        observer=observer,
    )

    assert [ref.name for ref in observed_refs] == ["example-policy", "example-deployment"]
    after = _operations_by_id(_journal_data(journal_path))
    assert after[observed_id]["state"] == "applied"
    assert after[unknown_id]["state"] == "in_progress"
    assert result.cleanup_complete is False
    undetermined = {str(entry.operation_id): entry for entry in result.undetermined_operations}
    assert unknown_id in undetermined
    unresolved_ref = undetermined[unknown_id].target
    assert unresolved_ref.api_version == "apps/v1"
    assert unresolved_ref.kind == "Deployment"
    assert unresolved_ref.name == "example-deployment"
    assert unresolved_ref.namespace == NAMESPACE


def test_receipt_remains_bounded() -> None:
    object_ref_module = load_contract_module("kimera.domain.object_ref")
    journal_module = load_contract_module("kimera.domain.journal")
    target = object_ref_module.ObjectRef(
        api_version="apps/v1",
        kind="Deployment",
        name="example-deployment",
        namespace=NAMESPACE,
        scope=object_ref_module.ObjectScope.NAMESPACED,
        uid="00000000-0000-0000-0000-000000000401",
        resource_version="40",
    )
    operation = journal_module.OperationRecord(
        operation_id=UUID("00000000-0000-4000-8000-000000000501"),
        run_id=RUN_UUID,
        action="make_vulnerable",
        exploit_type="privileged-containers",
        target=target,
        operation_class=journal_module.OperationClass.EXPERIMENT,
        state=journal_module.OperationState.APPLIED,
        digest="a" * 64,
        result="r" * 255,
        bundle_ref="bundle/" + "x" * 500,
    )
    run = journal_module.RunRecord(
        run_id=RUN_UUID,
        namespace=NAMESPACE,
        started_at="2026-01-01T00:00:00+00:00",
    )
    document = journal_module.JournalDocument(version=3, runs=(run,), operations=(operation,))

    receipt = journal_module.migrate(document).receipts[0]
    serialized = receipt.model_dump_json()
    receipt_keys = set(receipt.model_dump(mode="json"))

    assert len(serialized.encode("utf-8")) <= 1024
    assert receipt_keys == {
        "operation_id",
        "run_id",
        "state",
        "target_uid",
        "digest",
        "result",
        "bundle_ref",
    }
    assert "target" not in receipt_keys
    assert "spec" not in serialized
    assert "secret" not in serialized


def test_v1_journal_migrates_deterministically_through_v3(tmp_path: Path) -> None:
    migrations = load_contract_module("kimera.container.core.journal_migrations")
    source = _copy_fixture("v1-input.json", tmp_path)
    first_target = tmp_path / "first-v3.json"
    second_target = tmp_path / "second-v3.json"

    _migrate_once(migrations, source, first_target)
    _migrate_once(migrations, source, second_target)

    assert first_target.read_bytes() == second_target.read_bytes()
    actual = json.loads(first_target.read_text(encoding="utf-8"))
    assert actual == _expected_fixture(EXPECTED_V1_FIXTURE)
    assert actual["version"] == 3

    raw_operations = json.loads(source.read_text(encoding="utf-8"))["operations"]
    expected_ids = [str(_v1_operation_id(raw)) for raw in raw_operations]
    assert [operation["operation_id"] for operation in actual["operations"]] == expected_ids
    assert {operation["state"] for operation in actual["operations"]} == {"applied"}


def test_v2_journal_migrates_deterministically_to_v3(tmp_path: Path) -> None:
    migrations = load_contract_module("kimera.container.core.journal_migrations")
    source = _copy_fixture("v2-input.json", tmp_path)
    first_target = tmp_path / "first-v3.json"
    second_target = tmp_path / "second-v3.json"

    _migrate_once(migrations, source, first_target)
    _migrate_once(migrations, source, second_target)

    assert first_target.read_bytes() == second_target.read_bytes()
    actual = json.loads(first_target.read_text(encoding="utf-8"))
    assert actual == _expected_fixture(EXPECTED_V2_FIXTURE)
    assert actual["version"] == 3

    operations = _operations_by_id(actual)
    assert set(operations) == {V2_DEPLOYMENT_OP_ID, V2_AGGREGATE_OP_ID, V2_FAILED_OP_ID}

    deployment_ref = operations[V2_DEPLOYMENT_OP_ID]["target"]
    assert deployment_ref == {
        "api_version": "apps/v1",
        "kind": "Deployment",
        "name": "example-deployment",
        "namespace": NAMESPACE,
        "scope": "namespaced",
        "uid": "00000000-0000-0000-0000-000000000301",
        "resource_version": "41",
    }

    aggregate = operations[V2_AGGREGATE_OP_ID]
    aggregate_ref = aggregate["target"]
    assert aggregate["state"] == "in_progress"
    assert aggregate_ref["api_version"] is None
    assert aggregate_ref["kind"] is None
    assert aggregate_ref["name"] is None
    assert aggregate_ref["uid"] is None
    assert aggregate_ref["resource_version"] is None
    assert aggregate_ref["scope"] is None
    assert aggregate_ref["namespace"] == NAMESPACE

    assert operations[V2_DEPLOYMENT_OP_ID]["state"] == "applied"
    assert operations[V2_FAILED_OP_ID]["state"] == "failed"
    assert {operation["operation_class"] for operation in operations.values()} == {"experiment"}
    assert {operation["cleanup_of"] for operation in operations.values()} == {None}


def test_migration_does_not_modify_the_source_document(tmp_path: Path) -> None:
    migrations = load_contract_module("kimera.container.core.journal_migrations")
    source = _copy_fixture("v2-input.json", tmp_path)
    target = tmp_path / "migrated-v3.json"
    source_bytes = source.read_bytes()

    _migrate_once(migrations, source, target)

    assert source.read_bytes() == source_bytes
    assert json.loads(target.read_text(encoding="utf-8"))["version"] == 3
    assert {path.name for path in tmp_path.iterdir()} == {source.name, target.name}
