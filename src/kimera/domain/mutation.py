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

from collections.abc import Sequence
from enum import StrEnum
from typing import Any, Protocol, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, model_validator

from kimera.core import policy

from .object_ref import ObjectRef, validate_new_operation_ref

MUTATE_DEPLOYMENT = policy.MUTATE_DEPLOYMENT
MUTATE_NETWORK_POLICY = policy.MUTATE_NETWORK_POLICY
MUTATE_RBAC = policy.MUTATE_RBAC
MUTATE_NAMESPACE = policy.MUTATE_NAMESPACE
RUN_PROBE_POD = policy.RUN_PROBE_POD


class MutationFamily(StrEnum):
    """Persisted-mutation families, with values owned by the local mutation policy."""

    MUTATE_DEPLOYMENT = policy.MUTATE_DEPLOYMENT
    MUTATE_NETWORK_POLICY = policy.MUTATE_NETWORK_POLICY
    MUTATE_RBAC = policy.MUTATE_RBAC
    MUTATE_NAMESPACE = policy.MUTATE_NAMESPACE
    RUN_PROBE_POD = policy.RUN_PROBE_POD


MUTATION_FAMILIES = frozenset(member.value for member in MutationFamily)


class WriteClass(StrEnum):
    """Write treatment class. The hyphenated infrastructure value is operator-facing."""

    EXPERIMENT = "experiment"
    RECOVERY = "recovery"
    GUARD_INFRASTRUCTURE = "guard-infrastructure"


class EffectAction(StrEnum):
    """Typed operation slots. ``DELETE_COLLECTION`` is representable only to deny it."""

    CREATE_OWNED_OBJECT = "create_owned_object"
    PATCH_DEPLOYMENT = "patch_deployment"
    ROLLBACK_DEPLOYMENT = "rollback_deployment"
    PATCH_NAMESPACE_LABELS = "patch_namespace_labels"
    DELETE_OWNED_OBJECT = "delete_owned_object"
    DELETE_COLLECTION = "delete_collection"


class ObjectOwnership(StrEnum):
    """Ownership classification used before a guarded write is admitted."""

    RUN_OWNED = "run_owned"
    PREEXISTING_TYPED_MUTABLE = "preexisting_typed_mutable"
    INELIGIBLE = "ineligible"


class WriteOutcomeState(StrEnum):
    """Outcome of one object-side-effect slot."""

    IN_PROGRESS = "in_progress"
    APPLIED = "applied"
    FAILED = "failed"


class MutationContractError(ValueError):
    """An effect plan or write operation violates the mutation contract."""


class MutationWriteError(RuntimeError):
    """A write or its durable outcome recording failed after admission began."""


class MutationDeniedError(MutationWriteError):
    """The guard denied the write before dispatching it."""


class MutationConflictError(MutationWriteError):
    """The API reported an object conflict that must not be treated as adoption."""


class MutationDeadlineExceededError(MutationDeniedError):
    """The experiment run deadline expired before an object write."""


class EffectSpec(BaseModel):
    """One declared object-side-effect slot. Object payloads never enter the journal."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    action: EffectAction
    target: ObjectRef
    body: dict[str, Any] | None = None
    patch: tuple[dict[str, Any], ...] | None = None
    cleanup_of: UUID | None = None

    @model_validator(mode="after")
    def _validate_effect(self) -> Self:
        validate_new_operation_ref(self.target)
        if self.action is EffectAction.CREATE_OWNED_OBJECT and self.body is None:
            raise ValueError("create_owned_object requires body")
        if (
            self.action
            in {
                EffectAction.PATCH_DEPLOYMENT,
                EffectAction.PATCH_NAMESPACE_LABELS,
            }
            and self.patch is None
        ):
            raise ValueError(f"{self.action.value} requires patch")
        return self


class WriteSpec(BaseModel):
    """Complete composite write plan presented before its first object write."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    family: MutationFamily
    effects: tuple[EffectSpec, ...]
    recovery: bool = False

    @property
    def side_effect_count(self) -> int:
        """Maximum object-side-effect count to reserve atomically."""
        return len(self.effects)


class WriteOutcome(BaseModel):
    """Result of attempting one declared effect slot."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    effect: EffectSpec
    target: ObjectRef
    state: WriteOutcomeState
    error: str | None = None


class MutationOperation(Protocol):
    """Typed slots available after admission, reservation, locking, and journaling."""

    def create_owned_object(self, effect: EffectSpec) -> ObjectRef:
        """Consume one declared create slot."""
        ...

    def patch_deployment(self, effect: EffectSpec) -> ObjectRef:
        """Consume one declared Deployment patch slot."""
        ...

    def rollback_deployment(self, effect: EffectSpec) -> ObjectRef:
        """Consume one declared Deployment rollback slot."""
        ...

    def patch_namespace_labels(self, effect: EffectSpec) -> ObjectRef:
        """Consume one declared Namespace label patch slot."""
        ...

    def delete_owned_object(self, effect: EffectSpec) -> ObjectRef:
        """Consume one declared run-owned delete slot."""
        ...

    def operation_id_for(self, effect: EffectSpec) -> UUID:
        """Return the durable journal operation identifier for one declared effect."""
        ...

    def complete(self) -> None:
        """Finish the composite operation and release serialization state."""
        ...

    def abort(self, reason: str | None = None) -> None:
        """Abort unfinished slots without executing them."""
        ...


class MutationWriter(Protocol):
    """Single write surface supplied explicitly by CLI or MCP composition."""

    def begin_operation(
        self,
        family: str,
        effects: Sequence[EffectSpec],
        *,
        recovery: bool = False,
    ) -> MutationOperation:
        """Admit, reserve, lock, and journal a complete composite effect plan."""
        ...

    def create_guard_infrastructure_object(
        self,
        manifest: dict[str, Any],
        *,
        purpose: str,
    ) -> ObjectRef:
        """Create one budget-exempt guard object and track it in run state."""
        ...


def validate_mutation_family(family: str) -> MutationFamily:
    """Return the typed family or reject an identifier outside the policy vocabulary."""
    try:
        return MutationFamily(family)
    except ValueError as exc:
        raise MutationContractError(f"unsupported mutation family: {family}") from exc
