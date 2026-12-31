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

"""Command-line entry point for the dual-run harness.

Usage:
    PYTHONPATH=tools uv run python -m dualrun run      # execute the dual run, print the report
    PYTHONPATH=tools uv run python -m dualrun check    # verify frozen contracts show no drift
    PYTHONPATH=tools uv run python -m dualrun freeze   # regenerate the frozen contract snapshots
    PYTHONPATH=tools uv run python -m dualrun gate     # per-slice migration verdicts; exit 1 unless all pass
"""

import argparse
import sys
from pathlib import Path

from dualrun.contracts import (
    check_cli_contract,
    check_crd_contract,
    check_dynatrace_contract,
    check_golden_drift,
    freeze_contracts,
    snapshot_path,
)
from dualrun.drivers import LegacyDriver
from dualrun.gate import collect_evidence, exit_code, gate_json, gate_report
from dualrun.harness import FIXTURES_DIR, run_report
from dualrun.report import Status
from dualrun.scenarios import load_scenarios
from dualrun.slices import load_slices

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTRACTS_DIR = FIXTURES_DIR.parent / "contracts"


def _load() -> tuple[list, list]:
    scenarios = load_scenarios(FIXTURES_DIR / "scenarios.yaml")
    slices = load_slices(FIXTURES_DIR.parent / "slices.yaml")
    return scenarios, slices


def _run() -> int:
    scenarios, slices = _load()
    report = run_report(scenarios, slices, LegacyDriver(), {})
    print(report.to_json())
    failures = [
        result.scenario_id
        for result in report.scenarios
        if result.status in {Status.DIVERGENT, Status.ERROR}
    ]
    if failures:
        print(f"divergent or errored scenarios: {failures}", file=sys.stderr)
        return 1
    return 0


def _check() -> int:
    scenarios, _ = _load()
    drift: list[str] = []
    drift.extend(
        f"crd-api: {entry}"
        for entry in check_crd_contract(
            snapshot_path(CONTRACTS_DIR, "crd-api"), REPO_ROOT / "controller"
        )
    )
    drift.extend(
        f"cli-output: {entry}"
        for entry in check_cli_contract(snapshot_path(CONTRACTS_DIR, "cli-output"))
    )
    drift.extend(
        f"dynatrace-provider: {entry}"
        for entry in check_dynatrace_contract(snapshot_path(CONTRACTS_DIR, "dynatrace-provider"))
    )
    drift.extend(
        f"golden: {entry}" for entry in check_golden_drift(scenarios, CONTRACTS_DIR, LegacyDriver())
    )
    if drift:
        for entry in drift:
            print(entry, file=sys.stderr)
        return 1
    print("no contract drift")
    return 0


def _freeze() -> int:
    scenarios, _ = _load()
    written = freeze_contracts(REPO_ROOT, CONTRACTS_DIR, scenarios, LegacyDriver())
    for path in written:
        print(f"froze {path.relative_to(REPO_ROOT)}")
    return 0


def _gate() -> int:
    scenarios, slices = _load()
    evidence = collect_evidence(scenarios, slices, CONTRACTS_DIR, REPO_ROOT / "controller")
    verdicts = gate_report(slices, evidence)
    print(gate_json(verdicts))
    return exit_code(verdicts)


def main() -> int:
    """Dispatch the harness subcommands."""
    parser = argparse.ArgumentParser(prog="dualrun")
    parser.add_argument("command", choices=["run", "check", "freeze", "gate"])
    args = parser.parse_args()
    return {"run": _run, "check": _check, "freeze": _freeze, "gate": _gate}[args.command]()


if __name__ == "__main__":
    sys.exit(main())
