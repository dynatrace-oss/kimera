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
import os
import stat
import tempfile
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

_REQUIRED_FILES = {
    "run.json": 1,
    "journal.json": 3,
    "baseline.json": 1,
}


class StateIntegrityError(Exception):
    """Raised when local guarded-run state cannot be trusted."""


class ConsistencyReport(BaseModel):
    """Cross-file consistency decision for one guarded run."""

    model_config = ConfigDict(frozen=True)

    consistent: bool
    problems: tuple[str, ...] = ()


class StateStore:
    """Owner-only POSIX state store with atomic file replacement."""

    def __init__(self, root: Path) -> None:
        """Validate or create the canonical owner-only state root."""
        if os.name != "posix":
            raise StateIntegrityError("guarded run state requires POSIX ownership semantics")
        requested_root = Path(root)
        if not requested_root.is_absolute() or any(
            part in (".", "..") for part in requested_root.parts
        ):
            raise StateIntegrityError("state directory must be an absolute canonical path")
        if requested_root.is_symlink():
            raise StateIntegrityError("state directory must not be a symlink")
        self.root = requested_root
        self._validate_root()

    def environment_dir(self, cluster_uid: str, namespace_uid: str) -> Path:
        """Return the verified-environment state directory without creating it."""
        if not cluster_uid or not namespace_uid:
            raise ValueError("cluster and namespace UIDs are required")
        digest = hashlib.sha256((cluster_uid + namespace_uid).encode("utf-8")).hexdigest()[:16]
        return self.root / digest

    def ensure_environment_dir(self, cluster_uid: str, namespace_uid: str) -> Path:
        """Create the environment state directory with owner-only permissions."""
        directory = self.environment_dir(cluster_uid, namespace_uid)
        self._ensure_private_directory(directory)
        return directory

    def write_bytes(self, path: Path, content: bytes) -> None:
        """Atomically replace one state file and remove the temporary file on failure."""
        target = self._validate_target_path(path, must_exist=False)
        self._ensure_private_directory(target.parent)
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
        )
        temporary = Path(temporary_name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
            _fsync_directory(target.parent)
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise

    def read_bytes(self, path: Path) -> bytes:
        """Read one state file after ownership, permission, and symlink validation."""
        target = self._validate_target_path(path, must_exist=True)
        return target.read_bytes()

    def _validate_root(self) -> None:
        if not self.root.is_absolute():
            raise StateIntegrityError("state directory must be an absolute path")
        if any(part in (".", "..") for part in self.root.parts):
            raise StateIntegrityError("state directory must be canonical")
        if self.root.is_symlink():
            raise StateIntegrityError("state directory must not be a symlink")
        if not self.root.exists():
            self.root.mkdir(mode=0o700, parents=True)
            self.root.chmod(0o700)
        if not self.root.is_dir():
            raise StateIntegrityError("state path is not a directory")
        self._validate_owner_and_mode(self.root)

    def _validate_target_path(self, path: Path, *, must_exist: bool) -> Path:
        target = Path(path)
        if not target.is_absolute() or any(part in (".", "..") for part in target.parts):
            raise StateIntegrityError("state file path must be absolute and canonical")
        try:
            target.relative_to(self.root)
        except ValueError as e:
            raise StateIntegrityError("state file escapes the state directory") from e
        self._reject_symlink_components(target)
        if must_exist:
            if not target.is_file():
                raise StateIntegrityError("state file is missing")
            self._validate_owner_and_mode(target)
        return target

    def _reject_symlink_components(self, target: Path) -> None:
        current = self.root
        for part in target.relative_to(self.root).parts:
            current /= part
            if current.is_symlink():
                raise StateIntegrityError("state path must not contain symlink components")

    def _validate_owner_and_mode(self, path: Path) -> None:
        metadata = path.stat()
        if metadata.st_uid != os.geteuid():
            raise StateIntegrityError("state path is not owned by the effective user")
        mode = stat.S_IMODE(metadata.st_mode)
        if mode & 0o022:
            raise StateIntegrityError(
                "state path permissions allow unrelated local users to modify it"
            )

    def _ensure_private_directory(self, directory: Path) -> None:
        if directory.is_symlink():
            raise StateIntegrityError("state directory must not be a symlink")
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._validate_owner_and_mode(directory)
        if stat.S_IMODE(directory.stat().st_mode) != 0o700:
            directory.chmod(0o700)


def check_run_consistency(
    state_root: Path,
    *,
    cluster_uid: str,
    namespace_uid: str,
    run_id: str,
    profile_digest: str,
) -> ConsistencyReport:
    """Verify that run metadata, journal, and baseline describe the same run."""
    problems: list[str] = []
    try:
        store = StateStore(Path(state_root))
        environment_dir = store.environment_dir(cluster_uid, namespace_uid)
        documents: dict[str, dict[str, Any]] = {}
        for file_name, expected_schema in _REQUIRED_FILES.items():
            path = environment_dir / file_name
            try:
                document = json.loads(store.read_bytes(path).decode("utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, StateIntegrityError) as e:
                problems.append(f"{file_name}: unreadable or corrupt: {e}")
                continue
            if not isinstance(document, dict):
                problems.append(f"{file_name}: document is not an object")
                continue
            if document.get("schema_version") != expected_schema:
                problems.append(f"{file_name}: schema version mismatch")
            documents[file_name] = document
    except (OSError, StateIntegrityError, ValueError) as e:
        return ConsistencyReport(consistent=False, problems=(f"state store invalid: {e}",))

    if len(documents) != len(_REQUIRED_FILES):
        return ConsistencyReport(consistent=False, problems=tuple(problems))

    expected = {
        "run_id": run_id,
        "cluster_uid": cluster_uid,
        "namespace_uid": namespace_uid,
        "profile_digest": profile_digest,
    }
    for file_name, document in documents.items():
        for field, value in expected.items():
            if document.get(field) != value:
                problems.append(f"{file_name}: {field} mismatch")

    journal = documents["journal.json"]
    operations = journal.get("operations")
    if not isinstance(operations, list):
        problems.append("journal.json: operations is not a list")
    else:
        operation_ids: set[str] = set()
        for operation in operations:
            if not isinstance(operation, dict):
                problems.append("journal.json: operation is not an object")
                continue
            operation_id = operation.get("operation_id")
            if not isinstance(operation_id, str) or not operation_id:
                problems.append("journal.json: operation id is missing")
                continue
            if operation_id in operation_ids:
                problems.append("journal.json: duplicate operation id")
            operation_ids.add(operation_id)

    return ConsistencyReport(consistent=not problems, problems=tuple(problems))


def _fsync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
