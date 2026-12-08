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

from collections.abc import Iterable
from enum import StrEnum
from typing import Annotated, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StrictStr,
    TypeAdapter,
    model_validator,
)


class EvidenceKind(StrEnum):
    """Evidence types and interfaces that a provider can declare independently."""

    VULNERABILITY_FINDINGS = "vulnerability_findings"
    RUNTIME_EVENTS = "runtime_events"
    LOGS = "logs"
    TRACES = "traces"
    PROBLEMS = "problems"
    ENTITY_TOPOLOGY = "entity_topology"
    QUERY = "query"
    WRITE_BACK = "write_back"


class ProviderHealth(StrEnum):
    """The provider's declared condition in one environment."""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"


class WorkflowCoverage(StrEnum):
    """Coverage of a specific workflow request."""

    AVAILABLE = "available"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"


def _nonblank(value: str) -> str:
    if not value.strip():
        raise ValueError("expected nonblank text")
    return value


def _enum_name(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("expected an enum name as text")
    return value


_Identifier = Annotated[StrictStr, AfterValidator(_nonblank)]
_Kinds = frozenset[Annotated[EvidenceKind, BeforeValidator(_enum_name)]]
_Limit = Annotated[int, Field(ge=0, strict=True)]


class _Record(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", revalidate_instances="always")


class ProviderLimits(_Record):
    """Declared maxima. An omitted or null value means unknown."""

    max_rows: _Limit | None = None
    max_bytes: _Limit | None = None
    max_elapsed_ms: _Limit | None = None
    max_lookback_seconds: _Limit | None = None


class _Scope(_Record):
    source: _Identifier
    environment: _Identifier


class ProviderDescriptor(_Scope):
    """A versioned declaration for one exact source and environment."""

    version: _Identifier
    health: Annotated[ProviderHealth, BeforeValidator(_enum_name)]
    capabilities: _Kinds = frozenset()
    limits: ProviderLimits = Field(default_factory=ProviderLimits)


class CapabilityRequest(_Scope):
    """Required and optional capabilities for one workflow."""

    required: _Kinds = frozenset()
    optional: _Kinds = frozenset()

    @model_validator(mode="after")
    def _check_sets(self) -> Self:
        if not (self.required or self.optional):
            raise ValueError("request must name at least one capability")
        if self.required & self.optional:
            raise ValueError("required and optional capabilities must be disjoint")
        return self


class NegotiationResult(_Record):
    """The requested subset and its gaps. A missing registration has no descriptor."""

    provider: ProviderDescriptor | None
    coverage: Annotated[WorkflowCoverage, BeforeValidator(_enum_name)]
    available: _Kinds
    missing_required: _Kinds
    missing_optional: _Kinds


_DESCRIPTORS = TypeAdapter(tuple[ProviderDescriptor, ...])


class ProviderRegistry:
    """An offline snapshot indexed by opaque source and environment identifiers."""

    def __init__(self, descriptors: Iterable[ProviderDescriptor]) -> None:
        """Reject conflicting registrations, including identical duplicates."""
        self._providers: dict[tuple[str, str], ProviderDescriptor] = {}
        for descriptor in _DESCRIPTORS.validate_python(descriptors):
            key = (descriptor.source, descriptor.environment)
            if key in self._providers:
                raise ValueError(f"duplicate provider registration: {key!r}")
            self._providers[key] = descriptor

    def negotiate(self, request: CapabilityRequest) -> NegotiationResult:
        """Match explicit declarations without querying the provider or enforcing its limits."""
        request = CapabilityRequest.model_validate(request)
        provider = self._providers.get((request.source, request.environment))
        health = provider.health if provider is not None else ProviderHealth.UNAVAILABLE
        supported = (
            provider.capabilities
            if provider is not None and health is not ProviderHealth.UNAVAILABLE
            else frozenset()
        )
        missing_required = request.required - supported
        missing_optional = request.optional - supported
        if health is ProviderHealth.UNAVAILABLE or missing_required:
            coverage = WorkflowCoverage.UNAVAILABLE
        elif health is ProviderHealth.DEGRADED or missing_optional:
            coverage = WorkflowCoverage.DEGRADED
        else:
            coverage = WorkflowCoverage.AVAILABLE
        return NegotiationResult(
            provider=provider,
            coverage=coverage,
            available=(request.required | request.optional) & supported,
            missing_required=missing_required,
            missing_optional=missing_optional,
        )
