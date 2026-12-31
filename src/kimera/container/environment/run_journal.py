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
from pathlib import Path
from uuid import UUID

from ...domain.journal import JournalDocument
from ..core.journal_migrations import migrate_journal_data
from ..core.journal_store import JournalStateError, JournalStore
from .state_store import StateIntegrityError, StateStore

RUN_JOURNAL_FILE = "journal.json"
_SCHEMA_VERSION = 3
_ENVELOPE_FIELDS = frozenset(
    {"schema_version", "run_id", "cluster_uid", "namespace_uid", "profile_digest"}
)


def environment_key(cluster_uid: str, namespace_uid: str) -> str:
    """Return the verified-environment key used for local run state."""
    return hashlib.sha256((cluster_uid + namespace_uid).encode("utf-8")).hexdigest()[:16]


def environment_state_dir(state_root: Path, cluster_uid: str, namespace_uid: str) -> Path:
    """Return the environment-scoped state directory without creating it."""
    return state_root / environment_key(cluster_uid, namespace_uid)


class RunJournalStore(JournalStore):
    """Adapt the canonical journal document to the guarded-run state envelope."""

    def __init__(
        self,
        *,
        state_store: StateStore,
        path: Path,
        cluster_uid: str,
        namespace_uid: str,
    ) -> None:
        """Open and validate an existing environment journal envelope."""
        super().__init__(path=path, strict=True)
        self._state_store = state_store
        self._cluster_uid = cluster_uid
        self._namespace_uid = namespace_uid
        self._metadata = self._read_envelope_metadata()
        try:
            self._active_run_id = UUID(self._metadata["run_id"])
        except ValueError as exc:
            raise JournalStateError("guarded journal run_id is not a UUID") from exc

    def begin_run(self, namespace: str, run_id: UUID | None = None) -> UUID:
        """Select the run named by the environment envelope; mismatches fail closed."""
        expected_run_id = UUID(self._metadata["run_id"])
        selected_run_id = run_id or expected_run_id
        if selected_run_id != expected_run_id:
            raise JournalStateError("guarded journal run selection mismatch")
        return super().begin_run(namespace, selected_run_id)

    def load_state(self) -> JournalDocument:
        """Load the canonical v3 document embedded in the state envelope."""
        envelope = self._read_envelope()
        canonical = {key: value for key, value in envelope.items() if key not in _ENVELOPE_FIELDS}
        canonical.setdefault("version", 3)
        canonical.setdefault("runs", [])
        canonical.setdefault("operations", [])
        try:
            return migrate_journal_data(canonical)
        except (TypeError, ValueError) as exc:
            raise JournalStateError(f"invalid guarded journal state: {self.path}") from exc

    def _save(self, document: JournalDocument) -> None:
        canonical = document.model_dump(mode="json")
        envelope = {"schema_version": _SCHEMA_VERSION, **self._metadata, **canonical}
        payload = json.dumps(envelope, indent=2, sort_keys=True).encode("utf-8") + b"\n"
        self._state_store.write_bytes(self.path, payload)

    def _read_envelope_metadata(self) -> dict[str, str]:
        envelope = self._read_envelope()
        return {
            field: str(envelope[field])
            for field in ("run_id", "cluster_uid", "namespace_uid", "profile_digest")
        }

    def _read_envelope(self) -> dict[str, object]:
        try:
            document = json.loads(self._state_store.read_bytes(self.path).decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, StateIntegrityError) as exc:
            raise JournalStateError(
                f"guarded journal is missing or unreadable: {self.path}"
            ) from exc
        if not isinstance(document, dict):
            raise JournalStateError("guarded journal is not an object")
        self._validate_envelope(document)
        return document

    def _validate_envelope(self, document: dict[str, object]) -> None:
        if document.get("schema_version") != _SCHEMA_VERSION:
            raise JournalStateError("guarded journal schema_version must be 3")
        if document.get("version", 3) != 3:
            raise JournalStateError("guarded journal version must be 3")
        for field in ("run_id", "cluster_uid", "namespace_uid", "profile_digest"):
            if not isinstance(document.get(field), str) or not document[field]:
                raise JournalStateError(f"guarded journal is missing {field}")
        if document["cluster_uid"] != self._cluster_uid:
            raise JournalStateError("guarded journal cluster identity mismatch")
        if document["namespace_uid"] != self._namespace_uid:
            raise JournalStateError("guarded journal namespace identity mismatch")
        if not isinstance(document.get("operations", []), list):
            raise JournalStateError("guarded journal operations must be a list")
        if not isinstance(document.get("runs", []), list):
            raise JournalStateError("guarded journal runs must be a list")


def open_run_journal(state_root: Path, cluster_uid: str, namespace_uid: str) -> JournalStore:
    """Bind the shared journal store to the verified environment state directory."""
    state_store = StateStore(Path(state_root))
    path = state_store.environment_dir(cluster_uid, namespace_uid) / RUN_JOURNAL_FILE
    return RunJournalStore(
        state_store=state_store,
        path=path,
        cluster_uid=cluster_uid,
        namespace_uid=namespace_uid,
    )
