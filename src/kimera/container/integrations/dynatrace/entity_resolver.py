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

from collections import defaultdict
from collections.abc import Iterable
from operator import attrgetter
from typing import Annotated, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StrictStr,
    TypeAdapter,
    model_validator,
)

from kimera.domain.evidence_graph import Provenance, ProviderRef
from kimera.domain.workload_identity import WorkloadIdentity

_REQUIRED = (
    "cluster",
    "namespace",
    "workload_kind",
    "workload_name",
    "workload_uid",
    "pod_uid",
    "container_name",
)
_ANCHORS = ("cluster", "namespace", "workload_uid", "pod_uid")
_OPTIONAL = ("pod_name", "registry_digest")


def _nonblank(value: str) -> str:
    if not value.strip() or "\0" in value:
        raise ValueError("expected nonblank text without a null character")
    return value


_Text = Annotated[StrictStr, AfterValidator(_nonblank)]
_Digest = Annotated[
    StrictStr,
    Field(pattern=r"^(?:sha256:[0-9a-f]{64}|sha384:[0-9a-f]{96}|sha512:[0-9a-f]{128})$"),
]
_ENVIRONMENT = TypeAdapter(_Text)


class EntityObservation(Provenance):
    """Caller-normalized offline observation, not a Dynatrace wire format."""

    source: Literal["dynatrace"]
    ref: ProviderRef
    cluster: _Text | None = None
    namespace: _Text | None = None
    workload_kind: _Text | None = None
    workload_name: _Text | None = None
    workload_uid: _Text | None = None
    pod_uid: _Text | None = None
    container_name: _Text | None = None
    pod_name: _Text | None = None
    registry_digest: _Digest | None = None
    display_name: _Text | None = None

    @model_validator(mode="after")
    def _check_source(self) -> Self:
        if self.ref.source != self.source:
            raise ValueError("native reference and observation sources differ")
        return self


_OBSERVATIONS = TypeAdapter(tuple[EntityObservation, ...])


class _Result(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class MappingEvidence(_Result):
    """Missing fields describe this provider observation, not the supplied workload."""

    observation: EntityObservation
    missing_required: tuple[str, ...]
    missing_optional: tuple[str, ...]
    image_verified: bool


class EntityCandidate(_Result):
    """Compatible observations for one complete provider reference."""

    ref: ProviderRef
    evidence: tuple[MappingEvidence, ...]


class EntityResolution(_Result):
    """A selected container needs one complete observation and no competing entity."""

    status: Literal["resolved", "ambiguous", "missing"]
    selected: ProviderRef | None
    candidates: tuple[EntityCandidate, ...]


def resolve_entity(
    workload: WorkloadIdentity, *, environment: str, observations: Iterable[EntityObservation]
) -> EntityResolution:
    """Resolve one observed container from explicit identity fields at its observation instant."""
    environment = _ENVIRONMENT.validate_python(environment)
    digest = workload.registry_digest
    groups: defaultdict[ProviderRef, list[MappingEvidence]] = defaultdict(list)
    for row in _OBSERVATIONS.validate_python(observations):
        if row.ref.environment != environment or not row.covers(workload.observed_at):
            continue
        if not any(getattr(row, field) is not None for field in _ANCHORS):
            continue
        if any(
            (value := getattr(row, field)) is not None and value != getattr(workload, field)
            for field in (*_REQUIRED, "pod_name")
        ):
            continue
        if digest is not None and row.registry_digest is not None and row.registry_digest != digest:
            continue
        groups[row.ref].append(
            MappingEvidence(
                observation=row,
                missing_required=tuple(field for field in _REQUIRED if getattr(row, field) is None),
                missing_optional=tuple(field for field in _OPTIONAL if getattr(row, field) is None),
                image_verified=digest is not None and row.registry_digest == digest,
            )
        )

    candidates = tuple(
        EntityCandidate(
            ref=ref,
            evidence=tuple(
                sorted(groups[ref], key=lambda entry: entry.observation.model_dump_json())
            ),
        )
        for ref in sorted(groups, key=attrgetter("source", "environment", "kind", "native_id"))
    )
    selected = None
    if len(candidates) == 1 and any(not row.missing_required for row in candidates[0].evidence):
        selected = candidates[0].ref
    return EntityResolution(
        status="resolved" if selected else "ambiguous" if candidates else "missing",
        selected=selected,
        candidates=candidates,
    )
