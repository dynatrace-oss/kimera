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

import copy
import hashlib
import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from tests.environment_guard.support import (
    CLUSTER_UID,
    EXTRA_KEY,
    EXTRA_VALUE,
    NAMESPACE,
    NAMESPACE_UID,
    RUN_ID,
    USERNAME,
    load_contract_module,
    write_valid_profile,
)

FIXTURES = Path(__file__).parent.parent / "fixtures" / "environment_guard" / "state"

NOW = datetime(2026, 1, 1, 0, 5, tzinfo=UTC)
VALID_UNTIL = datetime(2027, 1, 1, tzinfo=UTC)
DEADLINE_EXPIRY = "2026-01-01T00:15:00Z"
RUN_ID_OTHER = "00000000-0000-0000-0000-000000000020"
OP_ID_ONE = "00000000-0000-0000-0000-000000000200"
OP_ID_TWO = "00000000-0000-0000-0000-000000000201"
PROFILE_DIGEST_PLACEHOLDER = "__PROFILE_DIGEST__"


class FakeApiError(Exception):
    """Stands in for kubernetes.client.exceptions.ApiException."""

    def __init__(self, status: int, reason: str = "") -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


class ObjectMeta:
    def __init__(
        self,
        *,
        name: str,
        namespace: str | None = None,
        labels: dict[str, str] | None = None,
        annotations: dict[str, str] | None = None,
        uid: str | None = None,
        resource_version: str | None = None,
    ) -> None:
        self.name = name
        self.namespace = namespace
        self.labels = dict(labels or {})
        self.annotations = dict(annotations or {})
        self.uid = uid
        self.resource_version = resource_version


class ConfigMapBody:
    def __init__(self, *, metadata: ObjectMeta, data: dict[str, str] | None = None) -> None:
        self.metadata = metadata
        self.data = dict(data or {})


def _serialize_config_map(body: ConfigMapBody) -> str:
    return json.dumps(
        {
            "metadata": {
                "name": body.metadata.name,
                "labels": body.metadata.labels,
                "annotations": body.metadata.annotations,
            },
            "data": body.data,
        },
        sort_keys=True,
    )


class FakeCluster:
    """In-memory API double with atomic-create conflict and resourceVersion compare-and-swap."""

    def __init__(self) -> None:
        self._config_maps: dict[tuple[str, str], ConfigMapBody] = {}
        self._objects: dict[tuple[str, str, str | None, str], dict[str, Any]] = {}
        self._mutex = threading.Lock()
        self._uid_sequence = 1000
        self.write_log: list[str] = []
        self.replace_history: list[dict[str, str]] = []
        self.plant_object(
            api_version="v1",
            kind="Namespace",
            namespace=None,
            name=NAMESPACE,
            uid=NAMESPACE_UID,
            labels={
                "pod-security.kubernetes.io/enforce": "baseline",
                "pod-security.kubernetes.io/audit": "restricted",
                "pod-security.kubernetes.io/warn": "restricted",
            },
        )

    def _next_uid(self) -> str:
        self._uid_sequence += 1
        return f"00000000-0000-0000-0000-{self._uid_sequence:012d}"

    # -- ConfigMap surface used by the lock store -----------------------------

    def create_namespaced_config_map(self, namespace: str, body: ConfigMapBody) -> ConfigMapBody:
        with self._mutex:
            key = (namespace, body.metadata.name)
            if key in self._config_maps:
                raise FakeApiError(409, "configmaps already exists")
            stored = copy.deepcopy(body)
            stored.metadata.namespace = namespace
            stored.metadata.uid = self._next_uid()
            stored.metadata.resource_version = "1"
            self._config_maps[key] = stored
            self.write_log.append(f"create configmap {namespace}/{body.metadata.name}")
            return copy.deepcopy(stored)

    def read_namespaced_config_map(self, name: str, namespace: str) -> ConfigMapBody:
        with self._mutex:
            key = (namespace, name)
            if key not in self._config_maps:
                raise FakeApiError(404, "configmaps not found")
            return copy.deepcopy(self._config_maps[key])

    def replace_namespaced_config_map(
        self, name: str, namespace: str, body: ConfigMapBody
    ) -> ConfigMapBody:
        with self._mutex:
            key = (namespace, name)
            if key not in self._config_maps:
                raise FakeApiError(404, "configmaps not found")
            stored = self._config_maps[key]
            if body.metadata.resource_version != stored.metadata.resource_version:
                raise FakeApiError(409, "resourceVersion conflict")
            replacement = copy.deepcopy(body)
            replacement.metadata.uid = stored.metadata.uid
            replacement.metadata.resource_version = str(
                int(stored.metadata.resource_version or "0") + 1
            )
            self._config_maps[key] = replacement
            self.write_log.append(f"replace configmap {namespace}/{name}")
            self.replace_history.append(dict(replacement.data))
            return copy.deepcopy(replacement)

    def delete_namespaced_config_map(
        self, name: str, namespace: str, body: Any | None = None
    ) -> None:
        with self._mutex:
            key = (namespace, name)
            if key not in self._config_maps:
                raise FakeApiError(404, "configmaps not found")
            preconditions = getattr(body, "preconditions", None)
            expected_version = getattr(preconditions, "resource_version", None)
            if (
                expected_version is not None
                and self._config_maps[key].metadata.resource_version != expected_version
            ):
                raise FakeApiError(409, "resourceVersion conflict")
            del self._config_maps[key]
            self.write_log.append(f"delete configmap {namespace}/{name}")

    # -- generic object inventory used by recovery tests ----------------------

    def plant_object(
        self,
        *,
        api_version: str,
        kind: str,
        namespace: str | None,
        name: str,
        uid: str,
        labels: dict[str, str] | None = None,
    ) -> None:
        self._objects[(api_version, kind, namespace, name)] = {
            "apiVersion": api_version,
            "kind": kind,
            "metadata": {
                "name": name,
                "namespace": namespace,
                "uid": uid,
                "labels": dict(labels or {}),
            },
        }

    def get_object(
        self, api_version: str, kind: str, namespace: str | None, name: str
    ) -> dict[str, Any] | None:
        found = self._objects.get((api_version, kind, namespace, name))
        return copy.deepcopy(found) if found is not None else None

    def delete_object(
        self,
        api_version: str,
        kind: str,
        namespace: str | None,
        name: str,
        expected_uid: str | None = None,
    ) -> bool:
        self.write_log.append(f"delete {kind} {namespace}/{name}")
        return self._objects.pop((api_version, kind, namespace, name), None) is not None

    def list_objects(self, namespace: str) -> list[dict[str, Any]]:
        return copy.deepcopy(
            [
                body
                for (_, kind, ns, name), body in self._objects.items()
                if ns == namespace or (kind == "Namespace" and ns is None and name == namespace)
            ]
        )

    # -- inspection helpers for assertions ------------------------------------

    def config_map(self, namespace: str, name: str) -> ConfigMapBody:
        return self.read_namespaced_config_map(name, namespace)

    def config_map_count(self, namespace: str) -> int:
        return sum(1 for (ns, _) in self._config_maps if ns == namespace)

    def object_write_log(self) -> list[str]:
        return [
            entry
            for entry in self.write_log
            if not entry.rsplit("/", 1)[-1].startswith("kimera-run-lock-")
        ]


def environment_key(cluster_uid: str = CLUSTER_UID, namespace_uid: str = NAMESPACE_UID) -> str:
    return hashlib.sha256((cluster_uid + namespace_uid).encode()).hexdigest()[:16]


def expected_lock_name() -> str:
    digest = hashlib.sha256((CLUSTER_UID + NAMESPACE_UID).encode()).hexdigest()[:32]
    return f"kimera-run-lock-{digest}"


def write_profile(tmp_path: Path) -> tuple[Path, str]:
    state_dir = tmp_path / "state"
    state_dir.mkdir(exist_ok=True)
    profile_path = write_valid_profile(tmp_path / "environment-profile.yaml", state_dir)
    return profile_path, hashlib.sha256(profile_path.read_bytes()).hexdigest()


def plant_state_fixture(state_root: Path, fixture_name: str, profile_digest: str) -> Path:
    environment_dir = state_root / environment_key()
    environment_dir.mkdir(parents=True, exist_ok=True)
    for file_name in ("run.json", "journal.json", "baseline.json"):
        raw = (FIXTURES / fixture_name / file_name).read_text(encoding="utf-8")
        (environment_dir / file_name).write_text(
            raw.replace(PROFILE_DIGEST_PLACEHOLDER, profile_digest), encoding="utf-8"
        )
    return environment_dir


def make_lock_store(cluster: FakeCluster) -> Any:
    lock_store_module = load_contract_module("kimera.container.environment.lock_store")
    return lock_store_module.LockStore(
        cluster, namespace=NAMESPACE, cluster_uid=CLUSTER_UID, namespace_uid=NAMESPACE_UID
    )


def open_run_lock(cluster: FakeCluster, profile_digest: str, run_id: str = RUN_ID) -> Any:
    store = make_lock_store(cluster)
    acquisition = store.acquire(
        run_id=run_id, profile_digest=profile_digest, deadline_expiry=DEADLINE_EXPIRY
    )
    assert acquisition.created is True
    return store


def test_first_mutation_opens_a_run(tmp_path: Path) -> None:
    session_module = load_contract_module("kimera.container.environment.session")
    cluster = FakeCluster()
    store = make_lock_store(cluster)
    profile_path, digest = write_profile(tmp_path)
    state_root = tmp_path / "state"

    result = session_module.admit_experiment(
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
    assert result.run_id == RUN_ID
    body = cluster.config_map(NAMESPACE, expected_lock_name())
    assert body.metadata.labels["app.kubernetes.io/managed-by"] == "kimera"
    assert body.metadata.labels["kimera.io/run-id"] == RUN_ID
    assert body.data["run_id"] == RUN_ID
    assert body.data["phase"] == "open"
    assert body.data["profile_digest"] == digest
    assert body.data["schema_version"] is not None
    assert body.data["deadline_expiry"] is not None
    assert body.data.get("active_operation_id") in (None, "")
    serialized = _serialize_config_map(body)
    for forbidden in (USERNAME, EXTRA_KEY, EXTRA_VALUE, "token"):
        assert forbidden not in serialized
    assert profile_path.name not in serialized


def test_lock_acquisition_race_has_one_winner(tmp_path: Path) -> None:
    _, digest = write_profile(tmp_path)
    cluster = FakeCluster()
    winner_store = make_lock_store(cluster)
    loser_store = make_lock_store(cluster)

    first = winner_store.acquire(
        run_id=RUN_ID, profile_digest=digest, deadline_expiry=DEADLINE_EXPIRY
    )
    second = loser_store.acquire(
        run_id=RUN_ID_OTHER, profile_digest=digest, deadline_expiry=DEADLINE_EXPIRY
    )

    assert first.created is True
    assert second.created is False
    assert second.lock.run_id == RUN_ID
    assert cluster.config_map_count(NAMESPACE) == 1
    surviving = cluster.config_map(NAMESPACE, expected_lock_name())
    assert surviving.data["run_id"] == RUN_ID
    assert surviving.metadata.resource_version == "1"

    replacement = ConfigMapBody(
        metadata=ObjectMeta(name=expected_lock_name(), namespace=NAMESPACE), data={}
    )
    with pytest.raises(FakeApiError) as conflict:
        cluster.create_namespaced_config_map(NAMESPACE, replacement)
    assert conflict.value.status == 409


def test_conditional_delete_preserves_a_replaced_lock(tmp_path: Path) -> None:
    _, digest = write_profile(tmp_path)
    cluster = FakeCluster()
    store = open_run_lock(cluster, digest)
    original = store.read()
    changed = store.compare_and_swap(original.resource_version, phase="recovery-required")

    assert store.delete_if_current(original.resource_version) is False
    assert store.read() is not None
    assert store.delete_if_current(changed.resource_version) is True
    assert store.read() is None


def test_concurrent_object_mutations_are_serialized(tmp_path: Path) -> None:
    lock_store_module = load_contract_module("kimera.container.environment.lock_store")
    _, digest = write_profile(tmp_path)
    cluster = FakeCluster()
    store_a = open_run_lock(cluster, digest)
    store_b = make_lock_store(cluster)

    observed = store_b.read()
    acquired = store_a.compare_and_swap(observed.resource_version, active_operation_id=OP_ID_ONE)
    with pytest.raises(lock_store_module.LockConflictError):
        store_b.compare_and_swap(observed.resource_version, active_operation_id=OP_ID_TWO)

    current = store_a.read()
    assert current.active_operation_id == OP_ID_ONE
    assert cluster.object_write_log() == []

    store_a.compare_and_swap(acquired.resource_version, active_operation_id=None)
    assert store_a.read().active_operation_id in (None, "")
    refreshed = store_b.read()
    retried = store_b.compare_and_swap(refreshed.resource_version, active_operation_id=OP_ID_TWO)
    assert retried.active_operation_id == OP_ID_TWO


def test_process_exit_does_not_release_an_unverified_run(tmp_path: Path) -> None:
    session_module = load_contract_module("kimera.container.environment.session")
    _, digest = write_profile(tmp_path)
    cluster = FakeCluster()
    store = open_run_lock(cluster, digest)
    state_root = tmp_path / "state"
    plant_state_fixture(state_root, "active_run", digest)

    lock = store.read()
    store.compare_and_swap(lock.resource_version, phase="cleaning")
    assert store.read().phase == "cleaning"
    del store  # the owning process exits before cleanup verification

    reincarnation = make_lock_store(cluster)
    durable = reincarnation.read()
    assert durable is not None
    assert durable.phase == "cleaning"
    assert durable.run_id == RUN_ID

    result = session_module.admit_experiment(
        lock_store=reincarnation,
        state_root=state_root,
        profile_digest=digest,
        username=USERNAME,
        now=NOW,
        run_deadline_seconds=900,
        candidate_run_id=RUN_ID_OTHER,
        profile_valid_until=VALID_UNTIL,
    )
    assert result.outcome == "denied"
    assert cluster.config_map_count(NAMESPACE) == 1
