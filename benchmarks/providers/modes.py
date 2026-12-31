# Copyright 2025 Dynatrace LLC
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

from collections.abc import Callable, Iterable
from datetime import datetime
from enum import StrEnum
from typing import TypeVar

from kimera.container.assessment.finding_evidence import FindingEvidenceReport
from kimera.container.assessment.multi_provider import (
    DynatraceRead,
    MultiProviderAssessment,
    Observation,
    Scope,
    assess_multi_provider,
)
from kimera.domain.evidence_graph import ProviderRef

DYNATRACE_SOURCE = "dynatrace"

_R = TypeVar("_R")

# Maps reported claim ids to unordered pairs; a pair is a frozenset of two claim ids.
Correlate = Callable[[MultiProviderAssessment], frozenset[frozenset[str]]]


class EvidenceMode(StrEnum):
    """Which provider evidence an assessment may read."""

    DYNATRACE_ONLY = "dynatrace-only"
    OPEN_SOURCE_ONLY = "open-source-only"
    COMBINED = "combined"


def select_inputs(
    mode: EvidenceMode,
    reads: Iterable[_R],
    observations: Iterable[Observation],
) -> tuple[tuple[_R, ...], tuple[Observation, ...]]:
    """Split supplied evidence by provider for one mode; reads are never inspected."""
    read_items = tuple(reads)
    observation_items = tuple(observations)
    if mode is EvidenceMode.COMBINED:
        return read_items, observation_items
    if mode is EvidenceMode.DYNATRACE_ONLY:
        return read_items, tuple(o for o in observation_items if o.ref.source == DYNATRACE_SOURCE)
    return (), tuple(o for o in observation_items if o.ref.source != DYNATRACE_SOURCE)


def assess_mode(
    mode: EvidenceMode,
    *,
    as_of: datetime,
    image: FindingEvidenceReport | None = None,
    reads: Iterable[DynatraceRead] = (),
    observations: Iterable[Observation] = (),
) -> MultiProviderAssessment:
    """Run the shared assessment on the evidence one mode may see."""
    selected_reads, selected_observations = select_inputs(mode, reads, observations)
    selected_image = None if mode is EvidenceMode.DYNATRACE_ONLY else image
    return assess_multi_provider(
        as_of=as_of,
        image=selected_image,
        reads=selected_reads,
        observations=selected_observations,
    )


def unavailable_observation(
    *, provider: str, claim: str, subject: str, scope: Scope
) -> Observation:
    """Record a provider that returned nothing usable; never an absence."""
    ref = ProviderRef(
        source=provider, environment=scope.target.environment, kind="provider", native_id=provider
    )
    return Observation(
        claim=claim,
        subject=subject,
        scope=scope,
        ref=ref,
        assertion="UNKNOWN",
        coverage="UNAVAILABLE",
    )


def correlated_pairs(assessment: MultiProviderAssessment) -> frozenset[frozenset[str]]:
    """Pair distinct current claims that share a subject."""
    by_subject: dict[str, set[str]] = {}
    for index in assessment.current_indices:
        observation = assessment.observations[index]
        by_subject.setdefault(observation.subject, set()).add(observation.claim)
    return frozenset(
        frozenset({first, second})
        for claims in by_subject.values()
        for first in claims
        for second in claims
        if first < second
    )
