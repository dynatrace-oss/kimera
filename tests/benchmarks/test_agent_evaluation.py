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

from pathlib import Path

import pytest
from pydantic import ValidationError

from benchmarks.agent.claims import MIN_N, Claim, Wording, load_claims
from benchmarks.agent.run import TASKS_PATH, TrialCapExceededError, load_tasks, run_trials
from benchmarks.agent.trial import Task, ToolCall, TrialLog, write_trial
from benchmarks.deterministic.scenario import load_scenarios

REPO = Path(__file__).resolve().parents[2]
SCENARIOS_PATH = REPO / "benchmarks" / "deterministic" / "scenarios.yaml"


class ScriptedDriver:
    """Return a fixed success pattern and record every trial id it runs."""

    def __init__(self, outcomes: list[bool]) -> None:
        """Bind the success outcome for each run, in order."""
        self._outcomes = list(outcomes)
        self.trial_ids: list[str] = []

    def run_trial(self, task: Task, trial_id: str) -> TrialLog:
        """Return a log for the next scripted outcome."""
        self.trial_ids.append(trial_id)
        return TrialLog(
            trial_id=trial_id,
            task_id=task.id,
            model="scripted",
            success=self._outcomes.pop(0),
        )


def _task(task_id: str) -> Task:
    return Task(id=task_id, prompt="List the workloads.", must_contain=["workload"])


def test_trial_log_records_calls_interventions_failures_and_tokens(tmp_path: Path) -> None:
    log = TrialLog(
        trial_id="t1-001",
        task_id="t1",
        model="scripted",
        success=False,
        tool_calls=[
            ToolCall(name="list-records", arguments={"kind": "findings"}, reply="{}"),
        ],
        interventions=1,
        failures=["turn budget exhausted"],
        input_tokens=120,
        output_tokens=35,
    )
    path = write_trial(log, tmp_path)
    restored = TrialLog.model_validate_json(path.read_text(encoding="utf-8"))
    assert restored.tool_calls[0].name == "list-records"
    assert restored.interventions == 1
    assert restored.failures == ["turn budget exhausted"]
    assert (restored.input_tokens, restored.output_tokens) == (120, 35)


def test_failed_trial_is_kept_not_dropped(tmp_path: Path) -> None:
    driver = ScriptedDriver([False, True])
    written = run_trials(driver, [_task("t1")], n_per_task=2, max_trials=2, out_dir=tmp_path)
    assert len(written) == 2
    failed = TrialLog.model_validate_json(written[0].read_text(encoding="utf-8"))
    assert failed.success is False
    assert failed.trial_id == "t1-001"


def test_claim_without_trial_ids_is_rejected() -> None:
    with pytest.raises(ValidationError):
        Claim(text="Lists findings.", wording=Wording.OBSERVED, n=1, trial_ids=[], failure_cases=[])


def test_claim_without_failure_cases_is_rejected() -> None:
    with pytest.raises(ValidationError):
        Claim.model_validate(
            {"text": "Lists findings.", "wording": "observed", "n": 1, "trial_ids": ["t1-001"]}
        )
    explicit = Claim(
        text="Lists findings.",
        wording=Wording.OBSERVED,
        n=1,
        trial_ids=["t1-001"],
        failure_cases=[],
    )
    assert explicit.failure_cases == []


@pytest.mark.parametrize(
    ("wording", "n", "accepted"),
    [
        (Wording.ALWAYS, MIN_N[Wording.ALWAYS] - 1, False),
        (Wording.ALWAYS, MIN_N[Wording.ALWAYS], True),
        (Wording.MOST, MIN_N[Wording.MOST] - 1, False),
        (Wording.MOST, MIN_N[Wording.MOST], True),
    ],
)
def test_claim_stronger_than_sample_size_is_rejected(
    wording: Wording, n: int, accepted: bool
) -> None:
    trial_ids = [f"t1-{index:03d}" for index in range(1, n + 1)]

    def build() -> Claim:
        return Claim(
            text="Lists findings.",
            wording=wording,
            n=n,
            trial_ids=trial_ids,
            failure_cases=[],
        )

    if accepted:
        assert build().n == n
    else:
        with pytest.raises(ValidationError):
            build()


def test_every_task_id_exists_in_deterministic_scenarios() -> None:
    scenario_ids = {scenario.id for scenario in load_scenarios(SCENARIOS_PATH).scenarios}
    task_ids = {task.id for task in load_tasks(TASKS_PATH)}
    assert task_ids
    assert task_ids <= scenario_ids, f"unknown task ids: {sorted(task_ids - scenario_ids)}"


def test_trial_cap_stops_the_run(tmp_path: Path) -> None:
    driver = ScriptedDriver([True] * 6)
    with pytest.raises(TrialCapExceededError):
        run_trials(
            driver,
            [_task("t1"), _task("t2"), _task("t3")],
            n_per_task=2,
            max_trials=5,
            out_dir=tmp_path,
        )
    assert driver.trial_ids == []
    assert list(tmp_path.iterdir()) == []


def test_trial_log_is_never_overwritten(tmp_path: Path) -> None:
    log = TrialLog(trial_id="t1-001", task_id="t1", model="scripted", success=True)
    write_trial(log, tmp_path)
    with pytest.raises(FileExistsError):
        write_trial(log, tmp_path)


def test_claims_file_loads_when_empty() -> None:
    assert load_claims(REPO / "benchmarks" / "agent" / "claims.yaml") == []
