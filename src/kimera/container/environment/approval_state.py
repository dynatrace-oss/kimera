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
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictStr,
    ValidationError,
    model_validator,
)

from kimera.domain.approval import ApprovalGrant

from .state_store import StateIntegrityError, StateStore

_HEX_DIGEST = r"^[0-9a-f]{64}$"
_NONCE = r"^[A-Za-z0-9_-]{22,128}$"
_Text = Annotated[StrictStr, Field(min_length=1)]
_HexDigest = Annotated[StrictStr, Field(pattern=_HEX_DIGEST)]


class ApprovalStateError(ValueError):
    """Raised when consumed-approval state cannot be trusted."""


class ApprovalLedgerEntry(BaseModel):
    """One durable nonce-consumption record."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    nonce: Annotated[StrictStr, Field(pattern=_NONCE)]
    artifact_digest: _HexDigest
    run_id: _Text
    key_fingerprint: _HexDigest
    not_before: AwareDatetime
    expires_at: AwareDatetime
    consumed_at: AwareDatetime

    @model_validator(mode="after")
    def _validate_window(self) -> Self:
        if self.expires_at <= self.not_before:
            raise ValueError("expires_at must be strictly after not_before")
        return self


class ApprovalLedger(BaseModel):
    """Environment-scoped consumed-approval ledger."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: Literal[1]
    cluster_uid: _Text
    namespace_uid: _Text
    entries: tuple[ApprovalLedgerEntry, ...] = ()

    @model_validator(mode="after")
    def _validate_unique_consumption(self) -> Self:
        nonces = {entry.nonce for entry in self.entries}
        run_ids = {entry.run_id for entry in self.entries}
        if len(nonces) != len(self.entries) or len(run_ids) != len(self.entries):
            raise ValueError("ledger entries must not duplicate a nonce or run")
        return self


def read_approval_ledger(
    state_root: Path,
    *,
    cluster_uid: str,
    namespace_uid: str,
) -> ApprovalLedger:
    """Read the ledger, treating an absent file as the empty pre-consumption state."""
    store = StateStore(Path(state_root))
    environment_dir = store.environment_dir(cluster_uid, namespace_uid)
    return _read_ledger(store, environment_dir, cluster_uid, namespace_uid)


def append_approval_consumption(
    store: StateStore,
    *,
    cluster_uid: str,
    namespace_uid: str,
    grant: ApprovalGrant,
    run_id: str,
    now: datetime,
) -> None:
    """Append one grant consumption through the state store's atomic replacement path."""
    if now.tzinfo is None or now.utcoffset() is None:
        raise ApprovalStateError("approval consumption time requires a timezone")
    environment_dir = store.environment_dir(cluster_uid, namespace_uid)
    ledger = _read_ledger(store, environment_dir, cluster_uid, namespace_uid)
    if grant.payload.nonce in {entry.nonce for entry in ledger.entries}:
        raise ApprovalStateError("approval nonce already consumed")
    if run_id in {entry.run_id for entry in ledger.entries}:
        raise ApprovalStateError("approval run consumption is duplicated")
    entry = ApprovalLedgerEntry(
        nonce=grant.payload.nonce,
        artifact_digest=grant.artifact_digest,
        run_id=run_id,
        key_fingerprint=grant.key_fingerprint,
        not_before=grant.payload.not_before,
        expires_at=grant.payload.expires_at,
        consumed_at=now.astimezone(UTC),
    )
    updated = ledger.model_copy(update={"entries": (*ledger.entries, entry)})
    payload = json.dumps(updated.model_dump(mode="json"), indent=2, sort_keys=True).encode() + b"\n"
    store.write_bytes(environment_dir / "approvals.json", payload)


def _read_ledger(
    store: StateStore,
    environment_dir: Path,
    cluster_uid: str,
    namespace_uid: str,
) -> ApprovalLedger:
    path = environment_dir / "approvals.json"
    empty = ApprovalLedger(schema_version=1, cluster_uid=cluster_uid, namespace_uid=namespace_uid)
    if not path.exists() and not path.is_symlink():
        return empty
    try:
        raw = store.read_bytes(path)
    except (OSError, StateIntegrityError) as exc:
        if not path.exists() and not path.is_symlink():
            return empty
        raise ApprovalStateError("approvals.json is unreadable") from exc
    try:
        ledger = ApprovalLedger.model_validate(json.loads(raw.decode("utf-8")))
    except (UnicodeDecodeError, json.JSONDecodeError, ValidationError, ValueError) as exc:
        raise ApprovalStateError("approvals.json is malformed") from exc
    if ledger.cluster_uid != cluster_uid or ledger.namespace_uid != namespace_uid:
        raise ApprovalStateError("approvals.json environment identity mismatch")
    return ledger
