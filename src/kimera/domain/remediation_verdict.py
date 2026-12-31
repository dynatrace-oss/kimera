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

from collections.abc import Mapping
from enum import StrEnum
from typing import Literal

from pydantic import Field, StrictBool

from kimera.domain.evidence_graph import _Record


class RemediationResult(StrEnum):
    """Verification verdicts, mirroring `RemediationResult` in the controller API."""

    NEEDS_REVIEW = "NEEDS_REVIEW"
    VERIFIED = "VERIFIED"
    INEFFECTIVE = "INEFFECTIVE"
    REGRESSED = "REGRESSED"
    INCONCLUSIVE = "INCONCLUSIVE"


class BaselineName(StrEnum):
    """Closed health-baseline vocabulary, mirroring `BaselineName` in the controller API."""

    SERVICE_HEALTH = "service-health"
    TOPOLOGY = "topology"
    REACHABILITY = "reachability"
    TELEMETRY_COVERAGE = "telemetry-coverage"
    KUBERNETES_BASELINE = "kubernetes-baseline"


Health = Literal["HEALTHY", "DEGRADED"]


class VerdictDocument(_Record):
    """Facts a verdict is computed from. Health maps hold only observed baselines."""

    finding_present_after: StrictBool
    required_baselines: tuple[BaselineName, ...] = Field(min_length=1, max_length=5)
    health_before: dict[BaselineName, Health] = Field(default_factory=dict)
    health_after: dict[BaselineName, Health] = Field(default_factory=dict)


class Verdict(_Record):
    """Verification result and the required baselines that lacked coverage."""

    result: RemediationResult
    missing_baselines: tuple[BaselineName, ...] = ()


def classify_verdict(document: VerdictDocument | Mapping[str, object]) -> Verdict:
    """Classify a verification document into one verdict. Reads the input, never mutates it.

    A required baseline healthy before and degraded after is REGRESSED, even when the finding is gone.
    A required baseline with no observation before or after gives INCONCLUSIVE.
    A baseline degraded both before and after gives NEEDS_REVIEW.

    Args:
        document: A `VerdictDocument`, or a mapping validated into one.

    Returns:
        The verdict and the required baselines missing coverage, in declared order.

    Raises:
        pydantic.ValidationError: If the document does not match the verdict schema.
    """
    doc = (
        document
        if isinstance(document, VerdictDocument)
        else VerdictDocument.model_validate(document)
    )
    required = tuple(dict.fromkeys(doc.required_baselines))
    missing = tuple(
        name for name in required if name not in doc.health_before or name not in doc.health_after
    )
    observed = [name for name in required if name not in missing]
    if any(
        doc.health_before[name] == "HEALTHY" and doc.health_after[name] == "DEGRADED"
        for name in observed
    ):
        return Verdict(result=RemediationResult.REGRESSED)
    if missing:
        return Verdict(result=RemediationResult.INCONCLUSIVE, missing_baselines=missing)
    if any(doc.health_after[name] == "DEGRADED" for name in observed):
        return Verdict(result=RemediationResult.NEEDS_REVIEW)
    if doc.finding_present_after:
        return Verdict(result=RemediationResult.INEFFECTIVE)
    return Verdict(result=RemediationResult.VERIFIED)
