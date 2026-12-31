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
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from kimera.domain.object_ref import ObjectRef, validate_new_operation_ref

from .object_state import reference_key
from .state_store import StateIntegrityError, StateStore
from .utc_format import format_utc_instant

_RUN_SCHEMA_VERSION = 1
_TRACKED = "tracked"
_DELETED = "deleted"


class RunStateStore:
    """Owner-only durable guard-infrastructure state for one run."""

    def __init__(
        self,
        *,
        state_store: StateStore,
        path: Path,
        run_id: str,
        cluster_uid: str,
        namespace_uid: str,
        profile_digest: str,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        """Bind the port to one already-validated run-state document."""
        self._state_store = state_store
        self._path = path
        self._run_id = run_id
        self._cluster_uid = cluster_uid
        self._namespace_uid = namespace_uid
        self._profile_digest = profile_digest
        self._clock = clock or (lambda: datetime.now(tz=UTC))
        self._read_document()

    def track_guard_object(self, object_ref: ObjectRef, purpose: str) -> None:
        """Record a successfully created guard object without creating a journal operation."""
        self._validate_entry(object_ref, purpose)
        document = self._read_document()
        records = self._records(document)
        if any(
            record.get("state") == _TRACKED and self._same_object(record, object_ref, purpose)
            for record in records
        ):
            raise StateIntegrityError("guard object is already tracked for this run")
        records.append(
            {
                "object_ref": object_ref.model_dump(mode="json"),
                "purpose": purpose,
                "state": _TRACKED,
                "tracked_at": format_utc_instant(self._clock()),
            }
        )
        self._write_document(document)

    def untrack_guard_object(self, object_ref: ObjectRef, purpose: str) -> None:
        """Mark a tracked guard object deleted after its safe deletion completes."""
        self._validate_entry(object_ref, purpose)
        document = self._read_document()
        for record in self._records(document):
            if record.get("state") == _TRACKED and self._same_object(record, object_ref, purpose):
                record["state"] = _DELETED
                record["deleted_at"] = format_utc_instant(self._clock())
                self._write_document(document)
                return
        raise StateIntegrityError("guard object is not tracked for this run")

    def is_tracked_guard_object(self, object_ref: ObjectRef, purpose: str) -> bool:
        """Return whether the exact object is active guard infrastructure for this run."""
        try:
            records = self._records(self._read_document())
        except StateIntegrityError:
            return False
        return any(
            record.get("state") == _TRACKED and self._same_object(record, object_ref, purpose)
            for record in records
        )

    def tracked_guard_objects(self, *, purpose: str | None = None) -> tuple[ObjectRef, ...]:
        """Return active guard-object references for residual scan and recovery visibility."""
        records = self._records(self._read_document())
        return tuple(
            self._object_ref(record)
            for record in records
            if record.get("state") == _TRACKED
            and (purpose is None or record.get("purpose") == purpose)
        )

    def _validate_entry(self, object_ref: ObjectRef, purpose: str) -> None:
        validate_new_operation_ref(object_ref)
        if not purpose or "\0" in purpose:
            raise ValueError("guard-infrastructure purpose must be non-empty text")

    def _read_document(self) -> dict[str, Any]:
        try:
            document = json.loads(self._state_store.read_bytes(self._path).decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, StateIntegrityError) as exc:
            raise StateIntegrityError("run state is missing or unreadable") from exc
        if not isinstance(document, dict):
            raise StateIntegrityError("run state is not an object")
        expected = {
            "schema_version": _RUN_SCHEMA_VERSION,
            "run_id": self._run_id,
            "cluster_uid": self._cluster_uid,
            "namespace_uid": self._namespace_uid,
            "profile_digest": self._profile_digest,
        }
        if any(document.get(field) != value for field, value in expected.items()):
            raise StateIntegrityError("run state does not match the admitted run")
        records = document.get("guard_objects", [])
        if not isinstance(records, list) or any(not isinstance(item, dict) for item in records):
            raise StateIntegrityError("run-state guard object records are malformed")
        for record in records:
            self._object_ref(record)
            if not isinstance(record.get("purpose"), str) or not record["purpose"]:
                raise StateIntegrityError("run-state guard object purpose is malformed")
            if record.get("state") not in {_TRACKED, _DELETED}:
                raise StateIntegrityError("run-state guard object state is malformed")
        return document

    def _write_document(self, document: dict[str, Any]) -> None:
        payload = json.dumps(document, indent=2, sort_keys=True).encode("utf-8") + b"\n"
        self._state_store.write_bytes(self._path, payload)

    def _records(self, document: dict[str, Any]) -> list[dict[str, Any]]:
        records = document.setdefault("guard_objects", [])
        if not isinstance(records, list):
            raise StateIntegrityError("run-state guard object records are malformed")
        return records

    def _same_object(self, record: dict[str, Any], object_ref: ObjectRef, purpose: str) -> bool:
        if record.get("purpose") != purpose:
            return False
        recorded = self._object_ref(record)
        if reference_key(recorded) != reference_key(object_ref):
            return False
        return recorded.uid is None or object_ref.uid is None or recorded.uid == object_ref.uid

    def _object_ref(self, record: dict[str, Any]) -> ObjectRef:
        value = record.get("object_ref")
        if not isinstance(value, dict):
            raise StateIntegrityError("run-state guard object reference is malformed")
        try:
            object_ref = ObjectRef.model_validate(value)
            validate_new_operation_ref(object_ref)
        except ValueError as exc:
            raise StateIntegrityError("run-state guard object reference is malformed") from exc
        return object_ref
