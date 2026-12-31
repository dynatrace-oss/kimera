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
from datetime import datetime
from typing import Annotated, Literal, Self

from pydantic import Field, TypeAdapter, model_validator

from kimera.domain.evidence_graph import ProviderRef, _Instant, _Text

from .finding_evidence import FindingEvidenceReport
from .multi_provider_sources import DynatraceRead, Scope, _bound_scope, _Record, _record

__all__ = [
    "Conflict",
    "DynatraceRead",
    "MultiProviderAssessment",
    "Observation",
    "ReadAssessment",
    "Scope",
    "assess_multi_provider",
]

_Freshness = Literal[
    "UNKNOWN", "NOT_YET_COLLECTED", "NOT_YET_OBSERVED", "NOT_YET_VALID", "EXPIRED", "CURRENT"
]


class Observation(_Record):
    """One source assertion. None for confidence or time means the source did not supply it."""

    claim: _Text
    subject: str = Field(pattern=r"\S")
    scope: Scope
    ref: ProviderRef
    assertion: Literal["PRESENT", "ABSENT", "NOT_OBSERVED", "UNKNOWN"]
    coverage: Literal["COMPLETE", "PARTIAL", "UNAVAILABLE"] = "COMPLETE"
    observed_at: _Instant | None = None
    collected_at: _Instant | None = None
    valid_from: _Instant | None = None
    valid_until: _Instant | None = None
    confidence: Annotated[float, Field(ge=0, le=1, strict=True, allow_inf_nan=False)] | None = None

    @model_validator(mode="after")
    def _supported(self) -> Self:
        if self.valid_until is not None and (
            self.valid_from is None or self.valid_until <= self.valid_from
        ):
            raise ValueError("valid_until needs an earlier valid_from")
        if self.coverage == "UNAVAILABLE" and self.assertion != "UNKNOWN":
            raise ValueError("unavailable evidence cannot support an assertion")
        if self.assertion in ("NOT_OBSERVED", "ABSENT") and self.coverage != "COMPLETE":
            raise ValueError("incomplete coverage cannot support a negative")
        if self.assertion == "NOT_OBSERVED" and self.scope.start is None:
            raise ValueError("NOT_OBSERVED needs a scoped period")
        return self

    def _freshness(self, cutoff: datetime) -> _Freshness:
        if self.collected_at is not None and self.collected_at > cutoff:
            return "NOT_YET_COLLECTED"
        if self.observed_at is None:
            return "UNKNOWN"
        if self.observed_at > cutoff:
            return "NOT_YET_OBSERVED"
        if any(
            start is not None and start > cutoff for start in (self.valid_from, self.scope.start)
        ):
            return "NOT_YET_VALID"
        if any(end is not None and end <= cutoff for end in (self.valid_until, self.scope.end)):
            return "EXPIRED"
        return "UNKNOWN" if self.valid_from is None else "CURRENT"


class ReadAssessment(_Record):
    """The original read and positions of its assertions in the combined report."""

    read: DynatraceRead
    coverage: Literal["RECORDS_OBSERVED", "NOT_OBSERVED", "PARTIAL", "UNAVAILABLE"]
    observation_indices: tuple[int, ...]
    unmapped_rows: tuple[int, ...]


class Conflict(_Record):
    """Positions of current observations making opposing assertions on one subject and scope."""

    present: tuple[int, ...]
    absent: tuple[int, ...]


class MultiProviderAssessment(_Record):
    """Supplied evidence in scan, read and explicit-observation order."""

    as_of: _Instant
    image: FindingEvidenceReport | None
    reads: tuple[ReadAssessment, ...]
    observations: tuple[Observation, ...]
    freshness: tuple[_Freshness, ...]
    current_indices: tuple[int, ...]
    conflicts: tuple[Conflict, ...]
    availability: Literal["AVAILABLE", "PARTIAL", "UNAVAILABLE"]
    exploitability: Literal["INCONCLUSIVE"] = "INCONCLUSIVE"


def _image_observations(image: FindingEvidenceReport) -> Iterable[Observation]:
    for row in image.findings:
        ref = ProviderRef(
            source="trivy",
            environment=image.report_sha256,
            kind="json_pointer",
            native_id=row.source_pointer,
        )
        yield Observation(
            claim="image_presence",
            assertion="PRESENT",
            subject=row.vulnerability_id,
            scope=Scope(target=ref),
            ref=ref,
        )


def _assess_read(read: DynatraceRead, offset: int) -> tuple[ReadAssessment, list[Observation]]:
    """Bind the saved query to the request before interpreting any native row."""
    status, native = read.result.status, read.result.evidence
    signals: list[Observation] = []
    unmapped: list[int] = []
    coverage: Literal["RECORDS_OBSERVED", "NOT_OBSERVED", "PARTIAL", "UNAVAILABLE"] = "UNAVAILABLE"
    if status == "truncated":
        coverage = "PARTIAL"
    if native is None:
        if status in ("ok", "empty"):
            raise ValueError("completed read lacks native evidence")
    else:
        if status not in ("ok", "empty", "truncated") or (
            status != "truncated" and bool(native.records) != (status == "ok")
        ):
            raise ValueError("read status disagrees with native evidence")
        scope = _bound_scope(read, native)
        if status == "empty":
            coverage = "NOT_OBSERVED"
            ref = ProviderRef(
                source="dynatrace",
                environment=read.request.environment,
                kind="query",
                native_id=native.query,
            )
            signals.append(
                Observation(
                    claim="query_records",
                    subject=read.request.family,
                    assertion="NOT_OBSERVED",
                    scope=scope,
                    ref=ref,
                    observed_at=read.observed_at,
                    collected_at=read.observed_at,
                    valid_from=scope.start,
                    valid_until=scope.end,
                )
            )
        else:
            if status == "ok":
                coverage = "RECORDS_OBSERVED"
            for index, row in enumerate(native.records):
                if (identity := _record(scope, row)) is None:
                    unmapped.append(index)
                else:
                    claim, subject, ref, observed = identity
                    signals.append(
                        Observation(
                            claim=claim,
                            subject=subject,
                            assertion="PRESENT",
                            scope=scope,
                            ref=ref,
                            observed_at=observed,
                            collected_at=read.observed_at,
                            coverage="PARTIAL" if status == "truncated" else "COMPLETE",
                        )
                    )
    return ReadAssessment(
        read=read,
        coverage=coverage,
        observation_indices=tuple(range(offset, offset + len(signals))),
        unmapped_rows=tuple(unmapped),
    ), signals


def assess_multi_provider(
    *,
    as_of: datetime,
    image: FindingEvidenceReport | None = None,
    reads: Iterable[DynatraceRead] = (),
    observations: Iterable[Observation] = (),
) -> MultiProviderAssessment:
    """Compare already collected observations at a timezone-aware cutoff. Does not read providers."""
    cutoff = TypeAdapter(_Instant).validate_python(as_of)
    signals = list(_image_observations(image)) if image is not None else []
    reports = []
    for captured in reads:
        read, native = _assess_read(DynatraceRead.model_validate(captured), len(signals))
        reports.append(read)
        signals.extend(native)
    signals.extend(Observation.model_validate(value) for value in observations)
    freshness = tuple(value._freshness(cutoff) for value in signals)
    current = tuple(
        i
        for i, state in enumerate(freshness)
        if state == "CURRENT" and signals[i].assertion != "UNKNOWN"
    )
    groups: defaultdict[tuple[str, str, Scope], dict[str, list[int]]] = defaultdict(dict)
    for index in current:
        value = signals[index]
        if value.assertion in ("PRESENT", "ABSENT"):
            group = groups[(value.claim, value.subject, value.scope)]
            group.setdefault(value.assertion, []).append(index)
    conflicts = tuple(
        Conflict(present=tuple(group["PRESENT"]), absent=tuple(group["ABSENT"]))
        for group in groups.values()
        if "PRESENT" in group and "ABSENT" in group
    )
    coverage: set[str] = {s.coverage for s in signals}
    coverage.update(r.coverage for r in reports)
    available = image is not None or bool(
        coverage & {"COMPLETE", "RECORDS_OBSERVED", "NOT_OBSERVED"}
    )
    partial = "PARTIAL" in coverage or (available and "UNAVAILABLE" in coverage)
    return MultiProviderAssessment(
        as_of=cutoff,
        image=image,
        reads=tuple(reports),
        observations=tuple(signals),
        freshness=freshness,
        current_indices=current,
        conflicts=conflicts,
        availability="PARTIAL" if partial else "AVAILABLE" if available else "UNAVAILABLE",
    )
