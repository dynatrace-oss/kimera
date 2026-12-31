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

import argparse
import json
import logging
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, TypeVar

import yaml
from pydantic import BaseModel, ConfigDict

from benchmarks.providers.metrics import (
    GroundTruth,
    correlation_scores,
    evidence_completeness,
    false_certainty_rate,
)
from benchmarks.providers.modes import (
    Correlate,
    EvidenceMode,
    assess_mode,
    correlated_pairs,
    unavailable_observation,
)
from kimera.container.assessment.multi_provider import Observation, Scope
from kimera.domain.evidence_graph import ProviderRef

logger = logging.getLogger(__name__)

PROVIDERS_DIR = Path(__file__).resolve().parent
FIXTURES_DIR = PROVIDERS_DIR.parents[1] / "tests" / "fixtures"
DEFAULT_TRIALS = 5
_NOT_APPLICABLE = "not applicable (scripted)"
_M = TypeVar("_M", bound=BaseModel)


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Scenario(_Frozen):
    """One pinned fixture run with the providers that returned nothing."""

    id: str
    as_of: datetime
    fixtures: tuple[str, ...]
    missing_providers: tuple[str, ...] = ()


class Scenarios(_Frozen):
    """Scenario list loaded from scenarios.yaml."""

    scenarios: tuple[Scenario, ...]


class Amendments(_Frozen):
    """Per-mode provider limitations copied into every result row."""

    limitations: dict[EvidenceMode, tuple[str, ...]]


class _FixtureRecord(_Frozen):
    assertion: Literal["PRESENT", "ABSENT"]
    confidence: float | None = None
    ref: ProviderRef


class ClaimFixture(_Frozen):
    """One claim about one subject with the source records that assert it."""

    claim: str
    subject: str
    scope: Scope
    observed_at: datetime
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    records: tuple[_FixtureRecord, ...]


class ResultRow(_Frozen):
    """Metrics and provider limits for one scenario, mode and trial."""

    scenario: str
    mode: EvidenceMode
    trial: int
    n: int
    latency_ms: float
    evidence_completeness: float
    correlation_precision: float
    correlation_recall: float
    false_certainty_rate: float
    query_count: int
    query_bytes: int
    query_volume_note: str
    tool_calls: int
    interventions: int
    tool_calls_note: str
    limitations: tuple[str, ...]


def load_model(path: Path, model: type[_M]) -> _M:
    """Parse the YAML file at path into model."""
    return model.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))


def _claim_observations(fixture: ClaimFixture) -> tuple[Observation, ...]:
    return tuple(
        Observation(
            claim=fixture.claim,
            subject=fixture.subject,
            scope=fixture.scope,
            ref=record.ref,
            assertion=record.assertion,
            observed_at=fixture.observed_at,
            valid_from=fixture.valid_from,
            valid_until=fixture.valid_until,
            confidence=record.confidence,
        )
        for record in fixture.records
    )


def run_matrix(
    *,
    scenarios: Scenarios,
    truth: GroundTruth,
    amendments: Amendments,
    fixtures_dir: Path,
    trials: int,
    correlate: Correlate = correlated_pairs,
) -> tuple[ResultRow, ...]:
    """Run every scenario in every mode for trials repeats and return one row per run."""
    rows: list[ResultRow] = []
    for scenario in scenarios.scenarios:
        paths = tuple(fixtures_dir / name for name in scenario.fixtures)
        fixture_bytes = sum(path.stat().st_size for path in paths)
        fixtures = tuple(
            ClaimFixture.model_validate_json(path.read_text(encoding="utf-8")) for path in paths
        )
        observations = tuple(
            observation for fixture in fixtures for observation in _claim_observations(fixture)
        ) + tuple(
            unavailable_observation(
                provider=provider,
                claim=fixture.claim,
                subject=fixture.subject,
                scope=fixture.scope,
            )
            for fixture in fixtures
            for provider in scenario.missing_providers
        )
        for mode in EvidenceMode:
            uses_dynatrace = mode is not EvidenceMode.OPEN_SOURCE_ONLY
            for trial in range(1, trials + 1):
                started = time.monotonic_ns()
                assessment = assess_mode(mode, as_of=scenario.as_of, observations=observations)
                latency_ms = (time.monotonic_ns() - started) / 1_000_000
                precision, recall = correlation_scores(correlate(assessment), truth)
                rows.append(
                    ResultRow(
                        scenario=scenario.id,
                        mode=mode,
                        trial=trial,
                        n=trials,
                        latency_ms=latency_ms,
                        evidence_completeness=evidence_completeness(assessment, truth),
                        correlation_precision=precision,
                        correlation_recall=recall,
                        false_certainty_rate=false_certainty_rate(assessment, truth),
                        query_count=1 if uses_dynatrace else 0,
                        query_bytes=fixture_bytes if uses_dynatrace else 0,
                        query_volume_note="offline fixture bytes, not live Dynatrace traffic",
                        tool_calls=0,
                        interventions=0,
                        tool_calls_note=_NOT_APPLICABLE,
                        limitations=amendments.limitations[mode],
                    )
                )
    return tuple(rows)


def write_exclusive(path: Path, text: str) -> None:
    """Create path with text; raise FileExistsError when it already exists."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as handle:
        handle.write(text)


def run_benchmark(*, trials: int, results_dir: Path) -> Path:
    """Run the pinned matrix and write one new result file."""
    scenarios = load_model(PROVIDERS_DIR / "scenarios.yaml", Scenarios)
    truth = load_model(PROVIDERS_DIR / "ground_truth.yaml", GroundTruth)
    amendments = load_model(PROVIDERS_DIR / "amendments.yaml", Amendments)
    rows = run_matrix(
        scenarios=scenarios,
        truth=truth,
        amendments=amendments,
        fixtures_dir=FIXTURES_DIR,
        trials=trials,
    )
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    path = results_dir / f"results-{stamp}.json"
    payload = {"rows": [row.model_dump(mode="json") for row in rows]}
    write_exclusive(path, json.dumps(payload, indent=2) + "\n")
    logger.info("Wrote %s", path)
    return path


def main() -> None:
    """Parse arguments and run the benchmark."""
    parser = argparse.ArgumentParser(
        description="Provider comparison benchmark (offline fixtures)."
    )
    parser.add_argument("--trials", type=int, default=DEFAULT_TRIALS)
    parser.add_argument("--results-dir", type=Path, default=PROVIDERS_DIR / "results")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    run_benchmark(trials=args.trials, results_dir=args.results_dir)


if __name__ == "__main__":
    main()
