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
from pathlib import Path
from typing import Any

import pytest

from benchmarks.deterministic.baseline import open_baseline
from benchmarks.deterministic.evaluator import evaluate
from benchmarks.deterministic.run import write_result
from benchmarks.deterministic.scenario import Scenario, load_scenarios

ROOT = Path(__file__).resolve().parents[2]
DETERMINISTIC = ROOT / "benchmarks" / "deterministic"
SCENARIOS = DETERMINISTIC / "scenarios.yaml"
METHODOLOGY = DETERMINISTIC / "METHODOLOGY.md"
SNAPSHOT = ROOT / "tests" / "fixtures" / "evidence_mcp" / "assessment.json"


class ScriptedTransport:
    """Return one reply per call, with isError taken from the script."""

    def __init__(self, errors: list[bool]) -> None:
        """Store the isError value for each successive call."""
        self._errors = list(errors)

    def call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Return the next scripted reply."""
        return {"result": {"isError": self._errors.pop(0)}}


def _scenario(deterministic: bool = True) -> Scenario:
    return Scenario(
        id="list-findings",
        tool="list-records",
        arguments={"collection": "findings"},
        expected_status="ok",
        deterministic=deterministic,
    )


def test_methodology_fixes_n_before_first_run() -> None:
    plan = load_scenarios(SCENARIOS)
    assert plan.n_runs >= 2
    assert f"N = {plan.n_runs}" in METHODOLOGY.read_text(encoding="utf-8")


def test_deterministic_scenario_gives_identical_statuses_in_all_runs() -> None:
    plan = load_scenarios(SCENARIOS)
    transport = open_baseline(SNAPSHOT)
    for scenario in plan.scenarios:
        if not scenario.deterministic:
            continue
        result = evaluate(scenario, transport, plan.n_runs)
        assert len(result.statuses) == plan.n_runs
        assert len(set(result.statuses)) == 1, scenario.id


def test_nondeterministic_scenario_reports_pass_rate_with_n() -> None:
    transport = ScriptedTransport([True, False, True, False])
    result = evaluate(_scenario(deterministic=False), transport, 4).model_dump()
    assert result["passes"] == 2
    assert result["n"] == 4
    assert result["pass_rate"] == 0.5
    assert result["passed"] is None


def test_deterministic_scenario_fails_on_one_divergent_run() -> None:
    transport = ScriptedTransport([False, False, False, False, True])
    result = evaluate(_scenario(), transport, 5)
    assert result.passes == 4
    assert len(set(result.statuses)) == 2
    assert result.passed is False


def test_results_file_is_never_overwritten(tmp_path: Path) -> None:
    target = tmp_path / "run.json"
    write_result(target, {"run": 1})
    with pytest.raises(FileExistsError):
        write_result(target, {"run": 2})
    assert json.loads(target.read_text(encoding="utf-8")) == {"run": 1}


def test_adversarial_source_is_rejected_until_fixtures_exist(tmp_path: Path) -> None:
    path = tmp_path / "scenarios.yaml"
    path.write_text(
        "n_runs: 2\n"
        "scenarios:\n"
        "  - id: injected\n"
        "    tool: list-records\n"
        "    arguments: {collection: findings}\n"
        "    expected_status: ok\n"
        "    source: adversarial\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="fixtures"):
        load_scenarios(path)


def test_every_real_scenario_matches_expected_status() -> None:
    plan = load_scenarios(SCENARIOS)
    transport = open_baseline(SNAPSHOT)
    for scenario in plan.scenarios:
        assert evaluate(scenario, transport, plan.n_runs).passed, scenario.id
