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
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid5

from ...domain.journal import (
    JournalDocument,
    OperationClass,
    OperationRecord,
    OperationState,
    RunRecord,
)
from ...domain.object_ref import ObjectRef, ObjectScope

V1_ID_NAMESPACE = UUID("3f7a6e5c-4d4a-4c9e-9f6d-000000000000")
DEPLOYMENT_PATCH_EXPLOIT_TYPES = frozenset(
    {
        "privileged-containers",
        "dangerous-capabilities",
        "host-namespace-sharing",
        "missing-resource-limits",
    }
)

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_JsonObject = dict[str, Any]


def write_text_atomic(path: Path, payload: str) -> None:
    """Write text through a same-directory temporary file, fsync, and rename."""
    if os.name != "posix":
        raise OSError("atomic journal writes require a POSIX platform")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        _fsync_directory(path.parent)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def legacy_object_ref(
    exploit_type: str,
    service: str,
    namespace: str,
    target_uid: str | None = None,
    resource_version: str | None = None,
) -> ObjectRef:
    """Map legacy identity to a typed reference without inferring aggregate objects."""
    if exploit_type in DEPLOYMENT_PATCH_EXPLOIT_TYPES and service:
        return ObjectRef(
            api_version="apps/v1",
            kind="Deployment",
            name=service,
            namespace=namespace,
            scope=ObjectScope.NAMESPACED,
            uid=target_uid,
            resource_version=resource_version,
        )
    return ObjectRef(
        api_version=None,
        kind=None,
        name=None,
        namespace=namespace or None,
        scope=None,
        uid=target_uid,
        resource_version=resource_version,
    )


def migrate_journal_data(data: object) -> JournalDocument:
    """Migrate a v1 or v2 journal document in memory, or validate v3."""
    if not isinstance(data, dict):
        return JournalDocument()
    version = data.get("version")
    if version == 3:
        return JournalDocument.model_validate(data)
    if version == 2:
        return _migrate_v2(data)
    return _migrate_v1(data)


def migrate_journal_file(source_path: Path, target_path: Path) -> JournalDocument:
    """Migrate a journal to a new v3 file without modifying the source."""
    if source_path.resolve() == target_path.resolve():
        raise ValueError("migration target must differ from source")
    data = json.loads(source_path.read_text(encoding="utf-8"))
    document = migrate_journal_data(data)
    payload = json.dumps(document.model_dump(mode="json"), indent=2) + "\n"
    write_text_atomic(target_path, payload)
    return document


def _migrate_v1(data: _JsonObject) -> JournalDocument:
    v2_operations: list[_JsonObject] = []
    v2_runs: list[_JsonObject] = []
    raw_operations = data.get("operations", [])
    if not isinstance(raw_operations, list):
        return JournalDocument()
    for raw in raw_operations:
        if not isinstance(raw, dict):
            continue
        key = ":".join(
            str(raw.get(field, ""))
            for field in ("action", "exploit_type", "service", "namespace", "timestamp")
        )
        operation_id = uuid5(V1_ID_NAMESPACE, key)
        run_id = uuid5(V1_ID_NAMESPACE, f"run:{operation_id}")
        started_at = _v1_timestamp(raw.get("timestamp"))
        namespace = str(raw.get("namespace", ""))
        v2_runs.append(
            {
                "run_id": str(run_id),
                "namespace": namespace,
                "started_at": started_at.isoformat(),
                "manual_recovery": False,
            }
        )
        v2_operations.append(
            {
                "operation_id": str(operation_id),
                "run_id": str(run_id),
                "action": str(raw.get("action", "")),
                "exploit_type": str(raw.get("exploit_type", "")),
                "service": str(raw.get("service", "")),
                "namespace": namespace,
                "state": "applied",
                "target_uid": None,
                "resource_version": None,
                "digest": None,
                "result": None,
                "bundle_ref": None,
                "intent_at": None,
                "applied_at": started_at.isoformat(),
                "failed_at": None,
                "verified_at": None,
            }
        )
    return _migrate_v2({"version": 2, "runs": v2_runs, "operations": v2_operations})


def _migrate_v2(data: _JsonObject) -> JournalDocument:
    runs = tuple(_migrate_run(raw) for raw in _required_list(data, "runs"))
    operations = tuple(_migrate_operation(raw) for raw in _required_list(data, "operations"))
    return JournalDocument(version=3, runs=runs, operations=operations)


def _migrate_run(raw: object) -> RunRecord:
    if not isinstance(raw, dict):
        raise ValueError("v2 run entries must be objects")
    return RunRecord.model_validate(raw)


def _migrate_operation(raw: object) -> OperationRecord:
    if not isinstance(raw, dict):
        raise ValueError("v2 operation entries must be objects")
    service = _required_string(raw, "service")
    namespace = _required_string(raw, "namespace")
    exploit_type = _required_string(raw, "exploit_type")
    state = _migrate_state(_required_string(raw, "state"))
    return OperationRecord(
        operation_id=UUID(_required_string(raw, "operation_id")),
        run_id=UUID(_required_string(raw, "run_id")),
        action=_required_string(raw, "action"),
        exploit_type=exploit_type,
        target=legacy_object_ref(
            exploit_type,
            service,
            namespace,
            target_uid=_optional_string(raw.get("target_uid")),
            resource_version=_optional_string(raw.get("resource_version")),
        ),
        operation_class=OperationClass.EXPERIMENT,
        cleanup_of=None,
        state=state,
        digest=_optional_string(raw.get("digest")),
        result=_optional_string(raw.get("result")),
        bundle_ref=_optional_string(raw.get("bundle_ref")),
        intent_at=_optional_datetime(raw.get("intent_at")),
        applied_at=_optional_datetime(raw.get("applied_at")),
        failed_at=_optional_datetime(raw.get("failed_at")),
        verified_at=_optional_datetime(raw.get("verified_at")),
    )


def _migrate_state(state: str) -> OperationState:
    if state == "intended":
        return OperationState.IN_PROGRESS
    return OperationState(state)


def _required_list(data: _JsonObject, key: str) -> list[object]:
    value = data.get(key)
    if not isinstance(value, list):
        raise ValueError(f"journal field {key} must be a list")
    return value


def _required_string(data: _JsonObject, key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str):
        raise ValueError(f"journal field {key} must be a string")
    return value


def _optional_string(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _optional_datetime(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError("journal timestamp must be ISO-8601") from exc
    if parsed.tzinfo is None:
        raise ValueError("journal timestamp must carry a timezone")
    return parsed


def _v1_timestamp(value: object) -> datetime:
    if not isinstance(value, str):
        return _EPOCH
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return _EPOCH


def _fsync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
