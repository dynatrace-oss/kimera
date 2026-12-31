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
import re
import sys
from pathlib import Path

from benchmarks.deterministic.baseline import open_baseline
from benchmarks.deterministic.evaluator import evaluate
from benchmarks.deterministic.scenario import load_scenarios

HERE = Path(__file__).resolve().parent
SCENARIOS = HERE / "scenarios.yaml"
RESULTS = HERE / "results"
RUN_ID = re.compile(r"[A-Za-z0-9_-]+")


def write_result(path: Path, payload: dict[str, object]) -> None:
    """Create a new result file. An existing file raises FileExistsError."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as stream:
        json.dump(payload, stream, indent=2)
        stream.write("\n")


def _run_id(value: str) -> str:
    if not RUN_ID.fullmatch(value):
        raise argparse.ArgumentTypeError("run id uses letters, digits, '-' and '_' only")
    return value


def main(argv: list[str] | None = None) -> int:
    """Run every scenario N times against the snapshot and write one result file."""
    parser = argparse.ArgumentParser(description="Deterministic evaluation of the read surface.")
    parser.add_argument("--run-id", type=_run_id, required=True)
    parser.add_argument("--snapshot", type=Path, required=True)
    args = parser.parse_args(argv)
    target = RESULTS / f"{args.run_id}.json"
    if target.exists():
        parser.error(f"result already exists: {target}")
    plan = load_scenarios(SCENARIOS)
    transport = open_baseline(args.snapshot)
    results = [evaluate(scenario, transport, plan.n_runs) for scenario in plan.scenarios]
    write_result(
        target,
        {
            "run_id": args.run_id,
            "n_runs": plan.n_runs,
            "snapshot": args.snapshot.name,
            "scenarios": [result.model_dump() for result in results],
        },
    )
    sys.stdout.write(f"{target}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
