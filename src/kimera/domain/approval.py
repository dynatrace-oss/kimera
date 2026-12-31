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

import re
from collections.abc import Collection
from datetime import UTC, datetime
from typing import Annotated, Self

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StrictInt,
    StrictStr,
    field_validator,
    model_validator,
)

from kimera.domain.environment import AuthenticatedCaller, CallerPredicates
from kimera.domain.mutation import MutationFamily

_RFC3339 = re.compile(
    r"^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d"
    r"(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$"
)
_NONCE = re.compile(r"^[A-Za-z0-9_-]{22,128}$")
_HEX_DIGEST = r"^[0-9a-f]{64}$"


def _rfc3339_instant(value: object) -> datetime:
    if not isinstance(value, str) or not _RFC3339.fullmatch(value):
        raise ValueError("expected an RFC 3339 timestamp with an explicit timezone")
    candidate = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise ValueError("expected a valid RFC 3339 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("timestamp requires an explicit timezone")
    return parsed.astimezone(UTC)


_Instant = Annotated[datetime, BeforeValidator(_rfc3339_instant)]
_HexDigest = Annotated[StrictStr, Field(pattern=_HEX_DIGEST)]
_NonceText = Annotated[StrictStr, Field(pattern=_NONCE.pattern)]
_PositiveOperations = Annotated[StrictInt, Field(gt=0)]


class _Record(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class ApprovalPayload(_Record):
    """Strict signed-approval payload binding one profile, caller, scope, window, and nonce."""

    version: StrictInt
    nonce: _NonceText
    profile_digest: _HexDigest
    caller: CallerPredicates
    families: frozenset[MutationFamily]
    max_operations: _PositiveOperations
    not_before: _Instant
    expires_at: _Instant

    @field_validator("version")
    @classmethod
    def _validate_version(cls, value: int) -> int:
        if value != 1:
            raise ValueError("approval payload version must be 1")
        return value

    @model_validator(mode="after")
    def _validate_window(self) -> Self:
        if self.expires_at <= self.not_before:
            raise ValueError("expires_at must be strictly after not_before")
        return self


class ApprovalGrant(_Record):
    """Cryptographically verified approval plus evidence derived from artifact bytes."""

    payload: ApprovalPayload
    artifact_digest: _HexDigest
    key_fingerprint: _HexDigest


class ApprovalBindingError(ValueError):
    """Raised when a verified payload does not bind to this invocation."""


def validate_approval_binding(
    *,
    payload: ApprovalPayload,
    profile_digest: str,
    caller: AuthenticatedCaller,
    profile_families: Collection[MutationFamily | str],
    profile_max_operations: int,
    now: datetime,
    consumed_nonces: Collection[str],
) -> None:
    """Validate every pure binding dimension without reading or mutating external state."""
    if payload.profile_digest != profile_digest:
        raise ApprovalBindingError("approval profile digest mismatch")
    if not payload.caller.matches(caller):
        raise ApprovalBindingError("approval caller predicate mismatch")
    ceiling = {
        family.value if isinstance(family, MutationFamily) else family
        for family in profile_families
    }
    approved = {family.value for family in payload.families}
    if not approved.issubset(ceiling):
        raise ApprovalBindingError("approval family outside the profile ceiling")
    if payload.max_operations > profile_max_operations:
        raise ApprovalBindingError("approval budget exceeds the profile ceiling")
    if now.tzinfo is None or now.utcoffset() is None:
        raise ApprovalBindingError("approval verification time requires a timezone")
    current = now.astimezone(UTC)
    if current < payload.not_before:
        raise ApprovalBindingError("approval is not yet valid")
    if current >= payload.expires_at:
        raise ApprovalBindingError("approval is expired")
    if payload.nonce in consumed_nonces:
        raise ApprovalBindingError("approval nonce already consumed")
