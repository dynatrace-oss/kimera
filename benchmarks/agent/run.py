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

from collections.abc import Sequence
from pathlib import Path

import click
import yaml
from pydantic import BaseModel, ConfigDict

from benchmarks.agent.driver import DEFAULT_MAX_TURNS, AgentDriver, AnthropicDriver
from benchmarks.agent.trial import Task, trial_path, write_trial

TASKS_PATH = Path(__file__).with_name("tasks.yaml")


class TrialCapExceededError(ValueError):
    """The planned trial count is above the cap. No trial starts."""


class TasksFile(BaseModel):
    """The tasks.yaml document."""

    model_config = ConfigDict(frozen=True)

    tasks: list[Task]


def load_tasks(path: Path) -> list[Task]:
    """Parse tasks.yaml into validated tasks."""
    return TasksFile.model_validate(yaml.safe_load(path.read_text(encoding="utf-8"))).tasks


def plan_trials(tasks: Sequence[Task], n_per_task: int) -> list[tuple[Task, str]]:
    """Pair each task with its trial ids, in run order."""
    return [
        (task, f"{task.id}-{index:03d}") for task in tasks for index in range(1, n_per_task + 1)
    ]


def run_trials(
    driver: AgentDriver,
    tasks: Sequence[Task],
    *,
    n_per_task: int,
    max_trials: int,
    out_dir: Path,
) -> list[Path]:
    """Run every planned trial and write one new log per trial.

    Refuses before any trial starts when the plan exceeds the cap or a log file exists.
    """
    plan = plan_trials(tasks, n_per_task)
    if len(plan) > max_trials:
        raise TrialCapExceededError(f"{len(plan)} trials planned, cap is {max_trials}")
    existing = [path for _, trial_id in plan if (path := trial_path(out_dir, trial_id)).exists()]
    if existing:
        raise FileExistsError(f"trial logs already exist: {existing[0]}")
    return [write_trial(driver.run_trial(task, trial_id), out_dir) for task, trial_id in plan]


@click.command()
@click.option("--model", required=True, help="Anthropic model id from METHODOLOGY.md.")
@click.option(
    "--snapshot",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    required=True,
    help="Saved assessment that the read surface serves.",
)
@click.option(
    "--out-dir",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    required=True,
    help="Existing directory for new trial logs.",
)
@click.option("--n-per-task", type=click.IntRange(min=1), required=True)
@click.option(
    "--max-trials",
    type=click.IntRange(min=1),
    required=True,
    help="Hard cap. The run refuses to start when the plan exceeds it.",
)
@click.option(
    "--max-turns", type=click.IntRange(min=1), default=DEFAULT_MAX_TURNS, show_default=True
)
@click.option(
    "--tasks",
    "tasks_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=TASKS_PATH,
    show_default=True,
)
def main(
    model: str,
    snapshot: Path,
    out_dir: Path,
    n_per_task: int,
    max_trials: int,
    max_turns: int,
    tasks_path: Path,
) -> None:
    """Run the agent benchmark and write one new trial log per trial."""
    tasks = load_tasks(tasks_path)
    driver = AnthropicDriver(model=model, snapshot=snapshot, max_turns=max_turns)
    try:
        written = run_trials(
            driver, tasks, n_per_task=n_per_task, max_trials=max_trials, out_dir=out_dir
        )
    except (TrialCapExceededError, FileExistsError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"wrote {len(written)} trial logs to {out_dir}")


if __name__ == "__main__":
    main()
