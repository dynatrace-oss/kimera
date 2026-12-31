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

from typing import Literal

from pydantic import BaseModel, ConfigDict

from kimera.container.assessment.multi_provider import MultiProviderAssessment

_Truth = Literal["PRESENT", "ABSENT", "UNKNOWN"]


class TruthClaim(BaseModel):
    """Expected state of one claim about one subject."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    claim: str
    subject: str
    state: _Truth


class GroundTruth(BaseModel):
    """Expected claims and the claim pairs a correct correlator reports."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    claims: tuple[TruthClaim, ...]
    pairs: tuple[tuple[str, str], ...]

    def pair_set(self) -> frozenset[frozenset[str]]:
        """Return the expected pairs as unordered sets."""
        return frozenset(frozenset(pair) for pair in self.pairs)


def evidence_completeness(assessment: MultiProviderAssessment, truth: GroundTruth) -> float:
    """Share of ground-truth claims with at least one non-UNAVAILABLE observation."""
    if not truth.claims:
        return 0.0
    covered = sum(
        1
        for expected in truth.claims
        if any(
            observation.claim == expected.claim
            and observation.subject == expected.subject
            and observation.coverage != "UNAVAILABLE"
            for observation in assessment.observations
        )
    )
    return covered / len(truth.claims)


def correlation_scores(
    reported: frozenset[frozenset[str]], truth: GroundTruth
) -> tuple[float, float]:
    """Return (precision, recall) of reported claim pairs; a zero denominator scores 0.0."""
    expected = truth.pair_set()
    hits = len(reported & expected)
    precision = hits / len(reported) if reported else 0.0
    recall = hits / len(expected) if expected else 0.0
    return precision, recall


def false_certainty_rate(assessment: MultiProviderAssessment, truth: GroundTruth) -> float:
    """Share of all observations asserting PRESENT or ABSENT where truth is UNKNOWN."""
    if not assessment.observations:
        return 0.0
    states = {(expected.claim, expected.subject): expected.state for expected in truth.claims}
    certain_wrong = sum(
        1
        for observation in assessment.observations
        if observation.assertion in ("PRESENT", "ABSENT")
        and states.get((observation.claim, observation.subject)) == "UNKNOWN"
    )
    return certain_wrong / len(assessment.observations)
