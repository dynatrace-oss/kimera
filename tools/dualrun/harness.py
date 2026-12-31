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

"""Dual-run orchestration.

Executes every fixture scenario through the legacy path and any registered Go
driver, and reports the comparison by field.
"""

from pathlib import Path

from dualrun.diff import diff_observations
from dualrun.drivers import GoDriver, LegacyDriver
from dualrun.observation import Observation
from dualrun.report import RunReport, ScenarioReport, Status
from dualrun.scenarios import Scenario
from dualrun.slices import Slice

FIXTURES_DIR = Path(__file__).resolve().parents[2] / "tests" / "dualrun" / "fixtures"


def capture_golden(observation: Observation) -> dict[str, object]:
    """The canonical capture as stored in the frozen golden files."""
    return observation.canonical()


def run_scenario(
    scenario: Scenario,
    legacy_driver: LegacyDriver,
    go_drivers: dict[str, GoDriver],
) -> ScenarioReport:
    """Run one scenario through both paths and compare the observations by field.

    A scenario without a registered Go driver reports ``unmigrated``: the
    difference report while the slice has no Go implementation. A legacy
    capture that itself errored reports ``error`` — the harness never treats
    its own failure as a migration result.
    """
    legacy = legacy_driver.run(scenario)
    identity = {
        "scenario_id": scenario.id,
        "slice": scenario.slice,
        "compatibility": scenario.compatibility.value,
        "baseline_tests": list(scenario.baseline_tests),
        "legacy": legacy,
    }
    if legacy.error is not None and not legacy.invocations and not legacy.api_calls:
        return ScenarioReport.model_validate(
            {**identity, "status": Status.ERROR, "error": legacy.error, "legacy_digest": ""}
        )
    digest = legacy.digest()
    driver = go_drivers.get(scenario.id)
    if driver is None:
        return ScenarioReport.model_validate(
            {**identity, "status": Status.UNMIGRATED, "legacy_digest": digest}
        )
    go = driver.run(scenario, legacy)
    diffs = diff_observations(legacy, go)
    return ScenarioReport.model_validate(
        {
            **identity,
            "status": Status.MATCH if not diffs else Status.DIVERGENT,
            "diffs": diffs,
            "legacy_digest": digest,
            "go_digest": go.digest(),
        }
    )


def run_report(
    scenarios: list[Scenario],
    slices: list[Slice],
    legacy_driver: LegacyDriver,
    go_drivers: dict[str, GoDriver],
) -> RunReport:
    """Run every scenario in slice order and assemble the full report.

    Go drivers are resolved per scenario through the slice registry: a slice
    naming a ``go_driver`` import string expects the caller to have registered
    the implementation under each of its scenario ids. Callers that pass an
    empty driver mapping get the honest default — every slice unmigrated.
    """
    by_id = {slice_.id: slice_ for slice_ in slices}

    def order(scenario: Scenario) -> int:
        return by_id[scenario.slice].order if scenario.slice in by_id else 1_000

    reports = [
        run_scenario(scenario, legacy_driver, go_drivers)
        for scenario in sorted(scenarios, key=order)
    ]
    return RunReport(scenarios=reports)
