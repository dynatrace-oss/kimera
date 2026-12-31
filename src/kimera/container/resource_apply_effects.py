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

"""Typed effect planning and execution for resource application."""

from typing import Any, Self

from kimera.domain.mutation import (
    EffectAction,
    EffectSpec,
    MutationWriter,
    WriteOutcome,
    WriteOutcomeState,
)
from kimera.domain.object_ref import ObjectRef, ObjectScope

from .mutation.write_handlers import object_ref_from_manifest


class ResourceApplyResult(tuple[int, int]):
    """Legacy count pair carrying declared effects and write outcomes."""

    _effects: tuple[EffectSpec, ...]
    _outcomes: tuple[WriteOutcome, ...]

    def __new__(
        cls,
        applied: int,
        total: int,
        *,
        effects: tuple[EffectSpec, ...] = (),
        outcomes: tuple[WriteOutcome, ...] = (),
    ) -> Self:
        """Construct the legacy pair while retaining typed write metadata."""
        result = super().__new__(cls, (applied, total))
        result._effects = effects
        result._outcomes = outcomes
        return result

    @property
    def effects(self) -> tuple[EffectSpec, ...]:
        """Declared object side effects, including client-side dry-run plans."""
        return self._effects

    @property
    def outcomes(self) -> tuple[WriteOutcome, ...]:
        """Outcomes for writes actually attempted; dry-run produces none."""
        return self._outcomes

    @property
    def object_refs(self) -> tuple[ObjectRef, ...]:
        """Object references returned by attempted writes."""
        return tuple(outcome.target for outcome in self._outcomes)


def create_effect(resource: dict[str, Any]) -> EffectSpec:
    """Declare the typed object side effect for one creatable manifest."""
    return EffectSpec(
        action=EffectAction.CREATE_OWNED_OBJECT,
        target=object_ref_from_manifest(resource),
        body=dict(resource),
    )


def deployment_patch_effect(
    deployment: str,
    namespace: str,
    patches: list[dict[str, Any]],
) -> EffectSpec:
    """Declare one typed Deployment patch effect."""
    target = ObjectRef(
        api_version="apps/v1",
        kind="Deployment",
        name=deployment,
        namespace=namespace,
        scope=ObjectScope.NAMESPACED,
    )
    return EffectSpec(
        action=EffectAction.PATCH_DEPLOYMENT,
        target=target,
        patch=tuple(patches),
    )


def execute_effects(
    mutation_writer: MutationWriter,
    family: str,
    effects: tuple[EffectSpec, ...],
) -> tuple[WriteOutcome, ...]:
    """Execute a complete effect plan through the injected writer."""
    operation = mutation_writer.begin_operation(family, effects)
    outcomes: list[WriteOutcome] = []
    try:
        for effect in effects:
            if effect.action is EffectAction.CREATE_OWNED_OBJECT:
                target = operation.create_owned_object(effect)
            elif effect.action is EffectAction.PATCH_DEPLOYMENT:
                target = operation.patch_deployment(effect)
            else:
                raise ValueError(f"unsupported resource application action: {effect.action}")
            outcomes.append(
                WriteOutcome(
                    effect=effect,
                    target=target,
                    state=WriteOutcomeState.APPLIED,
                )
            )
        operation.complete()
    except Exception:
        operation.abort("resource-application-failed")
        raise
    return tuple(outcomes)
