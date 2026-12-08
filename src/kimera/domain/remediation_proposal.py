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

from datetime import datetime
from hashlib import sha256
from itertools import chain, combinations
from typing import Annotated, Literal, Self

from pydantic import BaseModel, Field, StrictBool, model_validator

from kimera.domain.evidence_graph import (
    EvidenceNode,
    ProviderRef,
    WorkloadRevision,
    _Instant,
    _Record,
    _Text,
)

_Confidence = Annotated[float, Field(ge=0, le=1, strict=True, allow_inf_nan=False)]
_Index = Annotated[int, Field(ge=0, strict=True)]
# ProviderRef checks native identifiers in Python. Publish the equivalent string constraints.
_TextShape = {"pattern": r"\S", "not": {"pattern": "\0"}}
_NativeRef = Annotated[
    ProviderRef, Field(json_schema_extra={"patternProperties": {"^": _TextShape}})
]


class ObservationScope(_Record):
    """Target, filters and time window retained from an assessment observation."""

    target: ProviderRef
    cluster_uid: _Text | None = None
    namespace: _Text | None = None
    pod_uid: _Text | None = None
    container_name: _Text | None = None
    bucket: _Text | None = None
    family: _Text | None = None
    start: _Instant | None = None
    end: _Instant | None = None


class CitedObservation(_Record):
    """Provider assertion as recorded, independent of the change a reviewer proposes."""

    ref: ProviderRef
    claim: _Text
    subject: str = Field(pattern=r"\S")
    scope: ObservationScope
    assertion: Literal["PRESENT", "ABSENT", "NOT_OBSERVED", "UNKNOWN"]
    coverage: Literal["COMPLETE", "PARTIAL", "UNAVAILABLE"]
    observed_at: _Instant | None = None
    collected_at: _Instant | None = None
    valid_from: _Instant | None = None
    valid_until: _Instant | None = None
    confidence: _Confidence | None = None


class AssessmentReference(_Record):
    """Citation into the exact serialized report, including positions of contrary assertions."""

    report_version: Literal["multi-provider-assessment:v1"] = "multi-provider-assessment:v1"
    report_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$", max_length=64)]
    index: _Index
    as_of: _Instant
    observation: CitedObservation
    current: StrictBool
    opposing_indices: tuple[_Index, ...]


class _Conflict(_Record):
    present: tuple[_Index, ...]
    absent: tuple[_Index, ...]


class _ReportProjection(BaseModel):
    # Omit native reads and query text from the proposal.
    observations: tuple[CitedObservation, ...]
    as_of: _Instant
    current_indices: tuple[_Index, ...]
    conflicts: tuple[_Conflict, ...]
    exploitability: Literal["INCONCLUSIVE"]


def assessment_observation(report_json: bytes, index: int) -> AssessmentReference:
    """Cite an observation by the hash of the supplied report bytes and its zero-based position."""
    report = _ReportProjection.model_validate_json(report_json)
    if type(index) is not int or not 0 <= index < len(report.observations):
        raise ValueError("observation index outside report")
    opponents: list[int] = []
    for conflict in report.conflicts:
        if index in conflict.present:
            opponents.extend(conflict.absent)
        if index in conflict.absent:
            opponents.extend(conflict.present)
    if any(i >= len(report.observations) for i in chain(report.current_indices, opponents)):
        raise ValueError("assessment refers to an unknown observation")
    return AssessmentReference(
        report_sha256=sha256(report_json).hexdigest(),
        index=index,
        as_of=report.as_of,
        observation=report.observations[index],
        current=index in report.current_indices,
        opposing_indices=tuple(opponents),
    )


class ProposedChange(_Record):
    """Desired state of one setting or dependency. All three fields are descriptions."""

    kind: Literal["configuration", "dependency"]
    subject: _Text
    desired_state: _Text


class ProviderExtension(_Record):
    """Native fix advice and context. Each reference keeps its own provider and environment."""

    fix: _NativeRef | None = None
    security_advisor: tuple[_NativeRef, ...] = ()
    topology: tuple[_NativeRef, ...] = ()
    problems: tuple[_NativeRef, ...] = ()
    traces: tuple[_NativeRef, ...] = ()
    entities: tuple[_NativeRef, ...] = ()


class Recommendation(_Record):
    """One provider's advice with its own provenance and observed target-to-revision binding."""

    source: _Text | None = None
    environment: _Text | None = None
    source_version: _Text | None = None
    observed_at: _Instant | None = None
    expires_at: _Instant | None = None
    confidence: _Confidence | None = None
    change: ProposedChange | None = None
    target: EvidenceNode | None = None
    finding: ProviderRef | None = None
    extension: ProviderExtension = Field(default_factory=ProviderExtension)
    evidence: tuple[AssessmentReference, ...] = ()

    def _citation_gaps(
        self, citation: AssessmentReference, as_of: datetime, subject: str | None
    ) -> list[str]:
        record, target = citation.observation, self.target
        scope, gaps = record.scope, []
        if (record.ref.source, record.ref.environment) != (self.source, self.environment):
            gaps.append("evidence provider or environment mismatch")
        if record.subject != subject:
            gaps.append("finding mismatch")
        cluster = target.workload.cluster if target and target.workload else None
        if not target or target.ref != scope.target or scope.cluster_uid not in (None, cluster):
            gaps.append("evidence target mismatch")
        positive = record.assertion == "PRESENT" and record.coverage == "COMPLETE"
        if not positive or record.claim not in ("vulnerability_finding", "image_presence"):
            gaps.append("claim does not establish a finding")
        if citation.opposing_indices:
            gaps.append("assessment conflict")
        if not citation.current or record.observed_at is None or record.valid_from is None:
            gaps.append("current evidence unknown")
        starts = (record.observed_at, record.collected_at, record.valid_from, scope.start)
        if citation.as_of > as_of or any(t and t > citation.as_of for t in starts):
            gaps.append("future evidence")
        if (scope.start is None) != (scope.end is None):
            gaps.append("incomplete scope period")
        if any(t is not None and t <= as_of for t in (record.valid_until, scope.end)):
            gaps.append("evidence expired")
        if target and record.observed_at and not target.covers(record.observed_at):
            gaps.append("target binding does not cover observation")
        return gaps


class AdviceReview(_Record):
    """Positions in one recommendation's evidence list, with reasons for omitted support."""

    supporting_evidence: tuple[int, ...]
    uncertainties: tuple[str, ...]


class ProposalReview(_Record):
    """Conflicts refer to positions in the ordered recommendations, without choosing a winner."""

    advice: tuple[AdviceReview, ...] = ()
    supporting_recommendations: tuple[int, ...] = ()
    conflicts: tuple[tuple[int, int], ...] = ()
    uncertainties: tuple[str, ...] = ()


class RemediationProposal(_Record):
    """A review document. A supporting citation does not verify a fix or authorize a change."""

    schema_version: Literal["v1"] = "v1"
    status: Literal["NEEDS_REVIEW"] = "NEEDS_REVIEW"
    as_of: _Instant
    revision: WorkloadRevision
    finding: ProviderRef | None = None
    finding_subject: _Text | None = None
    change: ProposedChange | None = None
    expected_benefit: _Text | None = None
    reliability_impact: _Text | None = None
    performance_impact: _Text | None = None
    confidence: _Confidence | None = None
    prerequisites: tuple[_Text, ...] | None = None
    owner: _Text | None = None
    created_at: _Instant | None = None
    expires_at: _Instant | None = None
    rollback_plan: _Text | None = None
    verification_plan: _Text | None = None
    recommendations: tuple[Recommendation, ...] = ()
    review: ProposalReview = Field(default_factory=ProposalReview)

    @model_validator(mode="after")
    def _assess(self) -> Self:
        gaps = [f"missing {f}" for f in type(self).model_fields if getattr(self, f) is None]
        if not self.recommendations:
            gaps.append("no recommendations")
        start, end = self.created_at, self.expires_at
        if start and start > self.as_of:
            gaps.append("future proposal")
        if end and end <= self.as_of:
            gaps.append("proposal expired")
        if self.revision.rollout_revision is None:
            gaps.append("unknown rollout revision")
        current = start and end and start <= self.as_of < end
        reviews: list[AdviceReview] = []
        alternatives: dict[int, ProposedChange] = {}
        supports = []
        seen: dict[tuple[str, int], AssessmentReference] = {}
        for i, advice in enumerate(self.recommendations):
            required = type(advice).model_fields.keys() - {"confidence", "finding"}
            reasons = [f"missing {f}" for f in sorted(required) if getattr(advice, f) is None]
            same_issue = self.finding is not None and self.finding == advice.finding
            if not same_issue:
                reasons.append("missing or different finding")
            if advice.confidence is None:
                gaps.append(f"recommendation {i}: missing confidence")
            fix = advice.extension.fix
            if fix is None or (fix.source, fix.environment) != (advice.source, advice.environment):
                reasons.append("missing or mismatched native fix advice")
            if advice.observed_at and advice.observed_at > self.as_of:
                reasons.append("future advice")
            if advice.expires_at and advice.expires_at <= self.as_of:
                reasons.append("advice expired")
            target = advice.target
            bound = target and self.revision.rollout_revision and target.workload == self.revision
            if not bound:
                reasons.append("unbound or different revision")
            instants = (self.as_of, advice.observed_at)
            if target and (
                target.observed_at > self.as_of or any(t and not target.covers(t) for t in instants)
            ):
                reasons.append("target binding outside validity")
            if not advice.evidence:
                reasons.append("missing evidence")
            grounded = current and not reasons
            indices = []
            for j, citation in enumerate(advice.evidence):
                key = (citation.report_sha256, citation.index)
                if seen.setdefault(key, citation) != citation:
                    raise ValueError("inconsistent copies of the same assessment observation")
                missing = advice._citation_gaps(citation, self.as_of, self.finding_subject)
                if citation.observation.confidence is None:
                    gaps.append(f"recommendation {i}, evidence {j}: missing confidence")
                if grounded and not missing:
                    indices.append(j)
                reasons.extend(f"evidence {j}: {reason}" for reason in missing)
            result = AdviceReview(supporting_evidence=tuple(indices), uncertainties=tuple(reasons))
            reviews.append(result)
            if indices and advice.change == self.change:
                supports.append(i)
            if same_issue and bound and advice.change:
                alternatives[i] = advice.change
        conflicts = tuple(
            (i, j)
            for (i, a), (j, b) in combinations(alternatives.items(), 2)
            if a.kind == b.kind and a.subject == b.subject and a != b
        )
        if not supports:
            gaps.append("no grounded recommendation for the proposed change")
        review = ProposalReview(
            advice=tuple(reviews),
            supporting_recommendations=tuple(supports),
            conflicts=conflicts,
            uncertainties=tuple(gaps),
        )
        if "review" in self.model_fields_set and self.review != review:
            raise ValueError("supplied review differs from evidence")
        object.__setattr__(self, "review", review)
        return self
