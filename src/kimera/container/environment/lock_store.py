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
import re
from types import EllipsisType
from typing import Any, Final

from kubernetes import client
from pydantic import BaseModel, ConfigDict

LOCK_SCHEMA_VERSION: Final = "1"
_HEX_DIGEST = re.compile(r"^[0-9a-f]{64}$")
LOCK_PHASES: Final = frozenset({"open", "cleaning", "recovery-required", "closed"})
LOCK_PHASE_TRANSITIONS: Final = {
    "open": frozenset({"cleaning", "recovery-required"}),
    "cleaning": frozenset({"recovery-required", "closed"}),
    "recovery-required": frozenset({"closed"}),
}


class LockStoreError(Exception):
    """Raised when the durable run lock cannot be interpreted or updated safely."""


class LockConflictError(LockStoreError):
    """Raised when a resourceVersion-conditioned lock update loses a race."""


class LockDataError(LockStoreError):
    """Raised when a lock object is missing required run-state data."""


class EnvironmentLock(BaseModel):
    """Durable lock state decoded from the environment ConfigMap."""

    model_config = ConfigDict(frozen=True)

    run_id: str
    phase: str
    profile_digest: str
    active_operation_id: str | None
    deadline_expiry: str
    schema_version: str
    resource_version: str
    approval_digest: str | None = None


class LockAcquisition(BaseModel):
    """Result of an atomic lock-create attempt."""

    model_config = ConfigDict(frozen=True)

    created: bool
    lock: EnvironmentLock


def environment_lock_name(cluster_uid: str, namespace_uid: str) -> str:
    """Return the deterministic environment lock name."""
    digest = hashlib.sha256((cluster_uid + namespace_uid).encode()).hexdigest()[:32]
    return f"kimera-run-lock-{digest}"


def _status(error: BaseException) -> int | None:
    status = getattr(error, "status", None)
    return status if isinstance(status, int) else None


def _required_string(data: dict[str, Any], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value:
        raise LockDataError(f"run lock is missing required data key {key}")
    return value


def _decode_lock(body: Any) -> EnvironmentLock:
    metadata = getattr(body, "metadata", None)
    data = getattr(body, "data", None)
    expected_keys = {
        "run_id",
        "phase",
        "profile_digest",
        "active_operation_id",
        "deadline_expiry",
        "schema_version",
    }
    key_set = set(data) if isinstance(data, dict) else set()
    valid_key_sets = (expected_keys, expected_keys | {"approval_digest"})
    if metadata is None or not isinstance(data, dict) or key_set not in valid_key_sets:
        raise LockDataError("run lock object is malformed")
    active = data["active_operation_id"]
    phase = _required_string(data, "phase")
    schema_version = _required_string(data, "schema_version")
    resource_version = getattr(metadata, "resource_version", None)
    approval_digest = data.get("approval_digest")
    if (
        not isinstance(active, str)
        or phase not in LOCK_PHASES
        or schema_version != LOCK_SCHEMA_VERSION
        or not isinstance(resource_version, str)
        or not resource_version
        or (
            "approval_digest" in data
            and (
                not isinstance(approval_digest, str)
                or _HEX_DIGEST.fullmatch(approval_digest) is None
            )
        )
    ):
        raise LockDataError("run lock object is malformed")
    return EnvironmentLock(
        run_id=_required_string(data, "run_id"),
        phase=phase,
        profile_digest=_required_string(data, "profile_digest"),
        active_operation_id=active or None,
        deadline_expiry=_required_string(data, "deadline_expiry"),
        schema_version=schema_version,
        resource_version=resource_version,
        approval_digest=approval_digest if isinstance(approval_digest, str) else None,
    )


class LockStore:
    """ConfigMap-backed durable lock for one verified environment."""

    def __init__(self, api: Any, *, namespace: str, cluster_uid: str, namespace_uid: str) -> None:
        """Configure the environment identity used for the deterministic lock name."""
        self.api = api
        self.namespace = namespace
        self.cluster_uid = cluster_uid
        self.namespace_uid = namespace_uid
        self.name = environment_lock_name(cluster_uid, namespace_uid)

    def acquire(
        self,
        *,
        run_id: str,
        profile_digest: str,
        deadline_expiry: str,
        approval_digest: str | None = None,
    ) -> LockAcquisition:
        """Atomically create the lock or observe the winner after a create conflict."""
        if approval_digest is not None and (
            not isinstance(approval_digest, str) or _HEX_DIGEST.fullmatch(approval_digest) is None
        ):
            raise ValueError("approval digest must be lowercase hexadecimal SHA-256")
        lock_data = {
            "run_id": run_id,
            "phase": "open",
            "profile_digest": profile_digest,
            "active_operation_id": "",
            "deadline_expiry": deadline_expiry,
            "schema_version": LOCK_SCHEMA_VERSION,
        }
        if approval_digest is not None:
            lock_data["approval_digest"] = approval_digest
        body = client.V1ConfigMap(
            metadata=client.V1ObjectMeta(
                name=self.name,
                namespace=self.namespace,
                labels={
                    "app.kubernetes.io/managed-by": "kimera",
                    "kimera.io/run-id": run_id,
                },
                annotations={},
            ),
            data=lock_data,
        )
        try:
            created = self.api.create_namespaced_config_map(namespace=self.namespace, body=body)
            return LockAcquisition(created=True, lock=_decode_lock(created))
        except Exception as e:
            if _status(e) != 409:
                raise
        existing = self.read()
        if existing is None:
            raise LockStoreError("run lock create conflicted but no existing lock is readable")
        return LockAcquisition(created=False, lock=existing)

    def read(self) -> EnvironmentLock | None:
        """Read and decode the lock, returning None after deletion."""
        try:
            body = self.api.read_namespaced_config_map(name=self.name, namespace=self.namespace)
        except Exception as e:
            if _status(e) == 404:
                return None
            raise
        return _decode_lock(body)

    def compare_and_swap(
        self,
        resource_version: str,
        *,
        phase: str | None = None,
        active_operation_id: str | None | EllipsisType = ...,
    ) -> EnvironmentLock:
        """Replace lock state only when the supplied resourceVersion is current."""
        if not isinstance(resource_version, str) or not resource_version:
            raise ValueError("run lock resourceVersion is required")
        if phase is not None and phase not in LOCK_PHASES:
            raise ValueError("unknown run-lock phase")
        if isinstance(active_operation_id, str) and not active_operation_id:
            raise ValueError("active operation ID must be non-empty")
        current_body = self._read_body()
        current = _decode_lock(current_body)
        data = dict(getattr(current_body, "data", {}) or {})
        if phase is not None:
            if phase not in LOCK_PHASE_TRANSITIONS.get(current.phase, frozenset()):
                raise LockStoreError(
                    f"run-lock phase transition {current.phase} to {phase} is invalid"
                )
            data["phase"] = phase
        if active_operation_id is not ...:
            data["active_operation_id"] = active_operation_id or ""

        metadata = getattr(current_body, "metadata", None)
        replacement = client.V1ConfigMap(
            metadata=client.V1ObjectMeta(
                name=self.name,
                namespace=self.namespace,
                labels=dict(getattr(metadata, "labels", None) or {}),
                annotations=dict(getattr(metadata, "annotations", None) or {}),
                resource_version=resource_version,
            ),
            data=data,
        )
        try:
            replaced = self.api.replace_namespaced_config_map(
                name=self.name, namespace=self.namespace, body=replacement
            )
        except Exception as e:
            if _status(e) in (404, 409):
                raise LockConflictError(
                    "run lock resourceVersion compare-and-swap lost a race"
                ) from e
            raise
        return _decode_lock(replaced)

    def acquire_active_operation(self, operation_id: str) -> bool:
        """Attempt to make one operation the active holder through compare-and-swap."""
        lock = self.read()
        if lock is None or lock.active_operation_id is not None:
            return False
        try:
            self.compare_and_swap(lock.resource_version, active_operation_id=operation_id)
        except LockConflictError:
            return False
        return True

    def release_active_operation(self, operation_id: str) -> None:
        """Release the active operation when the caller is its current holder."""
        lock = self.read()
        if lock is None or lock.active_operation_id != operation_id:
            return
        self.compare_and_swap(lock.resource_version, active_operation_id=None)

    def delete(self) -> bool:
        """Delete the lock, treating an already-absent lock as deletion-complete."""
        try:
            self.api.delete_namespaced_config_map(name=self.name, namespace=self.namespace)
        except Exception as e:
            if _status(e) == 404:
                return True
            raise
        return True

    def delete_if_current(self, resource_version: str) -> bool:
        """Delete only the lock incarnation matching the supplied resourceVersion."""
        if not isinstance(resource_version, str) or not resource_version:
            raise ValueError("run lock resourceVersion is required")
        options = client.V1DeleteOptions(
            preconditions=client.V1Preconditions(resource_version=resource_version)
        )
        try:
            self.api.delete_namespaced_config_map(
                name=self.name,
                namespace=self.namespace,
                body=options,
            )
        except Exception as e:
            if _status(e) == 404:
                return True
            if _status(e) == 409:
                return False
            raise
        return True

    def _read_body(self) -> Any:
        try:
            return self.api.read_namespaced_config_map(name=self.name, namespace=self.namespace)
        except Exception as e:
            if _status(e) == 404:
                raise LockConflictError("run lock is absent") from e
            raise
