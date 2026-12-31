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

from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError

from kimera.domain.baseline import (
    MeasurementOutcome,
    MeasurementOutcomeRecord,
    MeasurementProtocol,
)

_TCP_OUTCOMES = frozenset({"open", "closed", "unknown"})
_HTTP_OUTCOMES = frozenset(
    {
        "status_1xx",
        "status_2xx",
        "status_3xx",
        "status_4xx",
        "status_5xx",
        "unreachable",
        "unknown",
    }
)


class MeasurementDifference(BaseModel):
    """One semantic difference in a fixed-matrix measurement."""

    model_config = ConfigDict(frozen=True)

    measurement: str
    field_path: str
    baseline_value: str | None = None
    post_cleanup_value: str | None = None


class MeasurementComparison(BaseModel):
    """Semantic comparison of baseline and post-cleanup matrix outcomes."""

    model_config = ConfigDict(frozen=True)

    matches: bool
    differences: tuple[MeasurementDifference, ...] = ()


class BaselineMeasurementDecision(BaseModel):
    """Whether determined baseline measurements permit the first experiment mutation."""

    model_config = ConfigDict(frozen=True)

    allows_experiment: bool
    requires_probe_cleanup: bool
    unknown_measurements: tuple[str, ...] = ()


class PostCleanupMeasurementDecision(BaseModel):
    """Whether post-cleanup measurement evidence is complete."""

    model_config = ConfigDict(frozen=True)

    complete: bool
    unknown_measurements: tuple[str, ...] = ()


def compare_measurement_sets(
    baseline: dict[str, dict[str, Any]], post_cleanup: dict[str, dict[str, Any]]
) -> MeasurementComparison:
    """Compare stable names, protocols, and outcome classes while ignoring diagnostics."""
    differences: list[MeasurementDifference] = []
    for name in sorted(set(baseline) | set(post_cleanup)):
        baseline_entry = baseline.get(name)
        post_cleanup_entry = post_cleanup.get(name)
        if baseline_entry is None or post_cleanup_entry is None:
            differences.append(
                MeasurementDifference(
                    measurement=name,
                    field_path="/presence",
                    baseline_value="present" if baseline_entry is not None else None,
                    post_cleanup_value="present" if post_cleanup_entry is not None else None,
                )
            )
            continue
        for field in ("protocol", "outcome"):
            baseline_value = _semantic_value(baseline_entry, field)
            post_cleanup_value = _semantic_value(post_cleanup_entry, field)
            if baseline_value != post_cleanup_value:
                differences.append(
                    MeasurementDifference(
                        measurement=name,
                        field_path=f"/{field}",
                        baseline_value=baseline_value,
                        post_cleanup_value=post_cleanup_value,
                    )
                )
    return MeasurementComparison(matches=not differences, differences=tuple(differences))


def evaluate_baseline_outcomes(
    outcomes: dict[str, dict[str, Any]],
) -> BaselineMeasurementDecision:
    """Treat only unknown baseline outcomes as blocking; refusal outcomes are valid."""
    unknown = _unknown_measurements(outcomes)
    return BaselineMeasurementDecision(
        allows_experiment=not unknown,
        requires_probe_cleanup=bool(unknown),
        unknown_measurements=unknown,
    )


def evaluate_post_cleanup_outcomes(
    outcomes: dict[str, dict[str, Any]],
) -> PostCleanupMeasurementDecision:
    """Treat unknown post-cleanup outcomes as incomplete, never as pass or fail proof."""
    unknown = _unknown_measurements(outcomes)
    return PostCleanupMeasurementDecision(complete=not unknown, unknown_measurements=unknown)


def classify_tcp_outcome(*, connected: bool, definitive_refusal: bool = False) -> str:
    """Classify a completed TCP attempt; indeterminate transport results stay unknown."""
    if connected:
        return "open"
    if definitive_refusal:
        return "closed"
    return "unknown"


def classify_http_outcome(
    *,
    status_code: int | None = None,
    definitive_refusal: bool = False,
    valid_response: bool = True,
) -> str:
    """Classify one HTTP GET attempt without converting indeterminate errors to reachability."""
    if status_code is not None and valid_response and 100 <= status_code <= 599:
        return f"status_{status_code // 100}xx"
    if definitive_refusal:
        return "unreachable"
    return "unknown"


def measurement_matrix_complete(
    outcomes: dict[str, dict[str, Any]], *, expected_names: set[str]
) -> bool:
    """Return whether every fixed matrix entry has a determined, protocol-valid outcome."""
    if set(outcomes) != expected_names:
        return False
    return not _unknown_measurements(outcomes)


def validate_measurement_outcomes(value: object) -> dict[str, dict[str, Any]] | None:
    """Validate non-empty matrix evidence without treating diagnostics as semantic fields."""
    if not isinstance(value, dict) or not value:
        return None
    validated: dict[str, dict[str, Any]] = {}
    for name, entry in value.items():
        if not isinstance(name, str) or not name or not isinstance(entry, dict):
            return None
        protocol_value = entry.get("protocol")
        outcome_value = entry.get("outcome")
        if not isinstance(protocol_value, str) or not isinstance(outcome_value, str):
            return None
        try:
            MeasurementOutcomeRecord(
                name=name,
                protocol=MeasurementProtocol(protocol_value),
                outcome=MeasurementOutcome(outcome_value),
            )
        except (TypeError, ValueError, ValidationError):
            return None
        validated[name] = dict(entry)
    return validated


def determined_measurement_evidence(value: object) -> dict[str, dict[str, Any]] | None:
    """Return validated evidence only when every outcome is determined."""
    outcomes = validate_measurement_outcomes(value)
    if outcomes is None or _unknown_measurements(outcomes):
        return None
    return outcomes


def _unknown_measurements(outcomes: dict[str, dict[str, Any]]) -> tuple[str, ...]:
    return tuple(name for name in sorted(outcomes) if not _determined(outcomes[name]))


def _determined(entry: dict[str, Any]) -> bool:
    protocol = entry.get("protocol")
    outcome = entry.get("outcome")
    if protocol == "tcp":
        return outcome in _TCP_OUTCOMES - {"unknown"}
    if protocol == "http":
        return outcome in _HTTP_OUTCOMES - {"unknown"}
    return False


def _semantic_value(entry: dict[str, Any], field: str) -> str | None:
    value = entry.get(field)
    return value if isinstance(value, str) else None
