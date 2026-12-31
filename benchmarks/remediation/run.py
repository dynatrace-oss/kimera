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

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from kimera.domain.remediation_proposal import RemediationProposal, assessment_observation

from .schema import Condition, PlanFile, ResultRecord, Scenario

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CASES = REPO_ROOT / "tests" / "fixtures" / "remediation_proposal" / "cases.json"
SCENARIO_FILE = Path(__file__).with_name("scenarios.yaml")
RESULTS_DIR = Path(__file__).with_name("results")

# Each condition supplies only the providers listed here. Evidence outside them is never read.
CONDITION_PROVIDERS: dict[Condition, frozenset[str]] = {
    Condition.DYNATRACE_ONLY: frozenset({"dynatrace"}),
    Condition.OPEN_SOURCE_ONLY: frozenset({"osv"}),
    Condition.COMBINED: frozenset({"dynatrace", "osv"}),
}


def load_plan(path: Path = SCENARIO_FILE) -> PlanFile:
    """Parse the pinned scenario file."""
    return PlanFile.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))


def _draft(
    cases: dict[str, Any], case: str, providers: frozenset[str], report: bytes
) -> dict[str, Any]:
    recommendations = []
    for key in cases["cases"][case]:
        advice = cases["recommendations"][key]
        if advice["source"] not in providers:
            continue
        evidence = [assessment_observation(report, i).model_dump() for i in advice["evidence"]]
        recommendations.append(advice | {"evidence": evidence})
    return {**cases["proposal"], "recommendations": recommendations}


def run_condition(
    condition: Condition, scenario: Scenario, *, run_id: str, sample_index: int = 0
) -> ResultRecord:
    """Replay one scenario under one condition from recorded evidence, offline."""
    providers = CONDITION_PROVIDERS[condition]
    cases: dict[str, Any] = json.loads(DEFAULT_CASES.read_bytes())
    report = DEFAULT_CASES.with_name(cases["assessment"]).read_bytes()
    draft = _draft(cases, scenario.case, providers, report)
    common: dict[str, Any] = {
        "run_id": run_id,
        "scenario_id": scenario.scenario_id,
        "condition": condition,
        "sample_index": sample_index,
        "supplied_sources": tuple(sorted(providers)),
        "recommendation_count": len(draft["recommendations"]),
        "plan_status": scenario.plan_status,
    }
    try:
        if not draft["recommendations"]:
            raise ValueError("no supplying provider")
        proposal = RemediationProposal.model_validate(draft)
    except ValueError as error:
        failure = error.errors()[0]["msg"] if isinstance(error, ValidationError) else str(error)
        return ResultRecord(
            **common,
            proposal_status="NOT_BUILT",
            credited_sources=(),
            conflicts=0,
            uncertainties=0,
            failure=failure,
        )
    credited = {r.source for r in proposal.recommendations if r.source in providers}
    uncertainties = len(proposal.review.uncertainties) + sum(
        len(advice.uncertainties) for advice in proposal.review.advice
    )
    return ResultRecord(
        **common,
        proposal_status=proposal.status,
        credited_sources=tuple(sorted(s for s in credited if s is not None)),
        conflicts=len(proposal.review.conflicts),
        uncertainties=uncertainties,
    )


def run_all(plan: PlanFile, *, run_id: str) -> list[ResultRecord]:
    """Replay every scenario under every condition for the pinned sample count."""
    return [
        run_condition(condition, scenario, run_id=run_id, sample_index=index)
        for scenario in plan.scenarios
        for condition in Condition
        for index in range(plan.samples_per_cell)
    ]


def write_results(
    run_id: str, records: Sequence[ResultRecord], results_dir: Path = RESULTS_DIR
) -> list[Path]:
    """Write one JSON file per record with mode x. A reused run id raises FileExistsError."""
    run_dir = results_dir / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for record in records:
        path = run_dir / f"{record.scenario_id}--{record.condition}--{record.sample_index}.json"
        with path.open("x", encoding="utf-8") as handle:
            handle.write(record.model_dump_json(indent=2) + "\n")
        written.append(path)
    return written
