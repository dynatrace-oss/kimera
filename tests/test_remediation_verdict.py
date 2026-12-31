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

from typing import Any

import pytest
from pydantic import ValidationError

from kimera.domain.remediation_verdict import (
    BaselineName,
    RemediationResult,
    VerdictDocument,
    classify_verdict,
)

REQUIRED = [BaselineName.SERVICE_HEALTH.value, BaselineName.TOPOLOGY.value]


def _doc(
    *,
    finding: bool,
    before: dict[str, str] | None = None,
    after: dict[str, str] | None = None,
    required: list[str] | None = None,
) -> dict[str, Any]:
    healthy = {name: "HEALTHY" for name in REQUIRED}
    return {
        "finding_present_after": finding,
        "required_baselines": required if required is not None else REQUIRED,
        "health_before": healthy if before is None else before,
        "health_after": healthy if after is None else after,
    }


@pytest.mark.parametrize(
    ("finding", "after", "expected"),
    [
        (False, None, RemediationResult.VERIFIED),
        (True, None, RemediationResult.INEFFECTIVE),
    ],
)
def test_classify_healthy_outcomes(
    finding: bool, after: dict[str, str] | None, expected: RemediationResult
) -> None:
    verdict = classify_verdict(_doc(finding=finding, after=after))
    assert verdict.result is expected
    assert verdict.missing_baselines == ()


def test_classify_regression_over_disappearance() -> None:
    after = {BaselineName.SERVICE_HEALTH.value: "DEGRADED", BaselineName.TOPOLOGY.value: "HEALTHY"}
    verdict = classify_verdict(_doc(finding=False, after=after))
    assert verdict.result is RemediationResult.REGRESSED


def test_missing_coverage_is_inconclusive() -> None:
    after = {BaselineName.SERVICE_HEALTH.value: "HEALTHY"}
    verdict = classify_verdict(_doc(finding=False, after=after))
    assert verdict.result is RemediationResult.INCONCLUSIVE
    assert verdict.missing_baselines == (BaselineName.TOPOLOGY,)


def test_missing_before_coverage_is_inconclusive() -> None:
    before = {BaselineName.SERVICE_HEALTH.value: "HEALTHY"}
    verdict = classify_verdict(_doc(finding=True, before=before))
    assert verdict.result is RemediationResult.INCONCLUSIVE
    assert verdict.missing_baselines == (BaselineName.TOPOLOGY,)


def test_regression_outranks_missing_coverage() -> None:
    after = {BaselineName.SERVICE_HEALTH.value: "DEGRADED"}
    verdict = classify_verdict(_doc(finding=False, after=after))
    assert verdict.result is RemediationResult.REGRESSED
    assert verdict.missing_baselines == ()


def test_accepts_model_instance() -> None:
    document = VerdictDocument.model_validate(_doc(finding=False))
    assert classify_verdict(document).result is RemediationResult.VERIFIED


def test_rejects_unknown_baseline() -> None:
    with pytest.raises(ValidationError):
        classify_verdict(_doc(finding=False, required=["falco"]))


def test_rejects_non_boolean_finding() -> None:
    with pytest.raises(ValidationError):
        classify_verdict(_doc(finding=False) | {"finding_present_after": "false"})


def test_degraded_before_and_after_needs_review() -> None:
    degraded = {name: "DEGRADED" for name in REQUIRED}
    verdict = classify_verdict(_doc(finding=False, before=degraded, after=degraded))
    assert verdict.result is RemediationResult.NEEDS_REVIEW
