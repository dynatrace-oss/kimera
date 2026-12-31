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
from collections.abc import Callable
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Self
from uuid import UUID

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictStr,
    field_validator,
    model_validator,
)


def _text(value: str) -> str:
    if not value.strip() or "\0" in value:
        raise ValueError("expected nonblank text without a null character")
    return value


def _utc(value: datetime) -> datetime:
    return value.astimezone(UTC)


_Text = Annotated[StrictStr, AfterValidator(_text)]
_Instant = Annotated[AwareDatetime, AfterValidator(_utc)]
_PositiveSeconds = Annotated[int, Field(gt=0, strict=True)]


class _Record(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class CredentialMode(StrEnum):
    """Exactly one credential source selected by the operator."""

    KUBECONFIG = "kubeconfig"
    IN_CLUSTER = "in_cluster"


class KubeconfigCredential(_Record):
    """Explicit kubeconfig file and context. Existence is verified during preflight."""

    path: Path
    context: _Text

    @field_validator("path")
    @classmethod
    def _validate_path(cls, value: Path) -> Path:
        rendered = str(value)
        if rendered in ("", ".") or "\0" in rendered:
            raise ValueError("kubeconfig path must be explicit")
        return value


class InClusterCredential(_Record):
    """Marker for in-cluster credentials. The YAML form is an empty mapping."""


class CredentialSelection(_Record):
    """Credential-mode selection with ambiguous combinations forbidden."""

    kubeconfig: KubeconfigCredential | None = None
    in_cluster: InClusterCredential | None = None

    @model_validator(mode="after")
    def _exactly_one_mode(self) -> Self:
        if (self.kubeconfig is None) == (self.in_cluster is None):
            raise ValueError("exactly one of kubeconfig or in_cluster is required")
        return self

    @property
    def mode(self) -> CredentialMode:
        """Selected credential mode after exclusivity validation."""
        if self.kubeconfig is not None:
            return CredentialMode.KUBECONFIG
        return CredentialMode.IN_CLUSTER


def _reject_pattern(value: str) -> str:
    if any(character in value for character in "*?[]") or value.startswith("arn:"):
        raise ValueError("caller identity must be exact, not a pattern or parsed ARN")
    return value


def _exact_identity(value: str) -> str:
    return _reject_pattern(_text(value))


class CallerPredicates(_Record):
    """Exact caller authorization predicates. Groups alone are never sufficient."""

    username: _Text | None = None
    groups: tuple[_Text, ...] = ()
    extra: dict[StrictStr, tuple[_Text, ...]] = Field(default_factory=dict)

    @field_validator("username")
    @classmethod
    def _validate_username(cls, value: str | None) -> str | None:
        return None if value is None else _exact_identity(value)

    @field_validator("groups")
    @classmethod
    def _validate_groups(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for group in value:
            _exact_identity(group)
        return value

    @field_validator("extra")
    @classmethod
    def _validate_extra(cls, value: dict[str, tuple[str, ...]]) -> dict[str, tuple[str, ...]]:
        for key, values in value.items():
            if not key or not key.isascii() or key != key.lower():
                raise ValueError("caller extra keys must be lowercase ASCII")
            _exact_identity(key)
            if not values or len(set(values)) != len(values):
                raise ValueError("caller extra values must be a non-empty duplicate-free set")
            for item in values:
                _exact_identity(item)
        return value

    @model_validator(mode="after")
    def _validate_predicates(self) -> Self:
        if self.username is None and not self.extra:
            raise ValueError("caller requires an exact username or exact extra predicate")
        return self

    def matches(self, caller: "AuthenticatedCaller") -> bool:
        """Evaluate exact equality while ignoring unrelated live groups and extra keys."""
        lowered_keys = [key.lower() for key in caller.extra]
        if len(lowered_keys) != len(set(lowered_keys)):
            return False
        if self.username is not None and caller.username != self.username:
            return False
        if not set(self.groups).issubset(caller.groups):
            return False
        for key, expected in self.extra.items():
            live_values = caller.extra.get(key)
            if live_values is None or len(set(live_values)) != len(live_values):
                return False
            if set(live_values) != set(expected):
                return False
        return True


class AuthenticatedCaller(_Record):
    """Identity returned by a live SelfSubjectReview."""

    username: _Text
    groups: tuple[_Text, ...] = ()
    extra: dict[StrictStr, tuple[_Text, ...]] = Field(default_factory=dict)


class EnvironmentIdentity(_Record):
    """Live-verified environment identity, never a namespace-name-only match."""

    cluster_uid: _Text
    namespace_name: _Text
    namespace_uid: _Text

    @property
    def state_key(self) -> str:
        """Stable local-state key derived from exact cluster and namespace identity."""
        return hashlib.sha256((self.cluster_uid + self.namespace_uid).encode()).hexdigest()[:16]

    @property
    def lock_suffix(self) -> str:
        """Stable lock-name suffix derived from the same identity pair."""
        return hashlib.sha256((self.cluster_uid + self.namespace_uid).encode()).hexdigest()[:32]


class RunPhase(StrEnum):
    """Durable run-lock phase. ``closed`` is transient and immediately precedes deletion."""

    OPEN = "open"
    CLEANING = "cleaning"
    RECOVERY_REQUIRED = "recovery-required"
    CLOSED = "closed"


class RelaxationMode(StrEnum):
    """Admission semantics selected for one invocation."""

    EXPERIMENT = "experiment"
    RECOVERY = "recovery"


class SessionDeniedError(Exception):
    """Raised when a guarded session or server-side dry-run is denied."""


class ServerDryRunDecision(_Record):
    """Stateless server-side dry-run authorization decision."""

    allowed: bool
    opens_run: bool = False
    joins_run: bool = False
    writes_journal_operation: bool = False
    consumes_budget: bool = False


def evaluate_server_dry_run(
    *,
    profile_digest: str,
    lock: dict[str, object] | None,
    local_state: dict[str, object] | None,
    authenticated_username: str,
    tenant_binding: Callable[[], bool],
) -> ServerDryRunDecision:
    """Evaluate stateless server-side dry-run admission without opening or joining a run."""
    if lock is not None:
        if lock.get("profile_digest") != profile_digest:
            raise SessionDeniedError("profile digest does not match the active run")
        if lock.get("phase") != "open":
            raise SessionDeniedError("active run is not open")
        if lock.get("active_operation_id") not in (None, ""):
            raise SessionDeniedError("active operation state is occupied")
        if not isinstance(local_state, dict) or local_state.get("consistent") is not True:
            raise SessionDeniedError("local run state is missing or inconsistent")
        if local_state.get("run_creator_username") != authenticated_username:
            raise SessionDeniedError("authenticated username differs from the run creator")
    try:
        bound = tenant_binding()
    except Exception as exc:
        raise SessionDeniedError("Dynatrace tenant binding verification failed") from exc
    if bound is not True:
        raise SessionDeniedError("Dynatrace tenant binding verification failed")
    return ServerDryRunDecision(allowed=True)


class EnvironmentSession(_Record):
    """Immutable verified context for one guarded mutation or recovery invocation."""

    identity: EnvironmentIdentity
    profile_digest: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    run_id: UUID
    username: _Text
    mutation_families: frozenset[_Text]
    max_operations: Annotated[int, Field(gt=0, strict=True)]
    phase: RunPhase
    run_deadline: _Instant
    convergence_deadline_seconds: _PositiveSeconds
    state_dir: Path
    relaxation_mode: RelaxationMode

    @model_validator(mode="after")
    def _canonical_state_dir(self) -> Self:
        if not self.state_dir.is_absolute():
            raise ValueError("state_dir must be an absolute canonical path")
        return self

    @property
    def namespace(self) -> str:
        """Authorized namespace name."""
        return self.identity.namespace_name

    def run_deadline_expired(self, now: datetime) -> bool:
        """A timestamp exactly equal to the deadline is expired."""
        if now.tzinfo is None:
            raise ValueError("deadline comparison requires an aware datetime")
        return now.astimezone(UTC) >= self.run_deadline

    def authorize_server_dry_run(
        self,
        *,
        lock: dict[str, object] | None,
        local_state: dict[str, object] | None,
        tenant_binding: Callable[[], bool],
    ) -> ServerDryRunDecision:
        """Authorize a stateless server dry-run through the canonical decision logic."""
        return evaluate_server_dry_run(
            profile_digest=self.profile_digest,
            lock=lock,
            local_state=local_state,
            authenticated_username=self.username,
            tenant_binding=tenant_binding,
        )
