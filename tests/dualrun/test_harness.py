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

"""End-to-end harness proof: the real baseline fixture set runs through the
legacy CLI for capture, every slice without a Go implementation reports
``unmigrated``, and injected Go drivers prove the match/divergent paths are
non-vacuous."""

import json

import pytest
from dualrun.drivers import GoDriver, LegacyDriver
from dualrun.harness import FIXTURES_DIR, run_report, run_scenario
from dualrun.observation import Observation
from dualrun.report import RunReport, Status
from dualrun.scenarios import Scenario, load_scenarios
from dualrun.slices import Slice, load_slices


@pytest.fixture(scope="module")
def scenarios() -> list[Scenario]:
    return load_scenarios(FIXTURES_DIR / "scenarios.yaml")


@pytest.fixture(scope="module")
def slices() -> list[Slice]:
    return load_slices(FIXTURES_DIR.parent / "slices.yaml")


@pytest.fixture(scope="module")
def report(scenarios: list[Scenario], slices: list[Slice]) -> RunReport:
    """One real end-to-end run over every baseline fixture, shared by the module."""
    return run_report(scenarios, slices, LegacyDriver(), {})


class TestEndToEndRun:
    def test_every_fixture_scenario_ran(self, report: RunReport, scenarios: list[Scenario]) -> None:
        assert {r.scenario_id for r in report.scenarios} == {s.id for s in scenarios}

    def test_no_scenario_errored(self, report: RunReport) -> None:
        errored = [r.scenario_id for r in report.scenarios if r.status is Status.ERROR]
        assert not errored, f"scenarios errored: {errored}"

    def test_every_slice_without_go_reports_unmigrated(self, report: RunReport) -> None:
        # The operator executes nothing yet: unmigrated IS the difference report,
        # and the legacy capture attached to it is the migration reference.
        assert report.scenarios, "a vacuous run proves nothing"
        for result in report.scenarios:
            assert result.status is Status.UNMIGRATED, (
                f"{result.scenario_id}: unexpected status {result.status}"
            )
            assert result.legacy_digest, f"{result.scenario_id}: no legacy capture digest"
            assert result.diffs == [], "unmigrated results carry no field diffs"

    def test_legacy_capture_is_not_vacuous(self, report: RunReport) -> None:
        # Parity spot-checks against the behavior the baseline tests assert, proving
        # the harness really executed the legacy CLI rather than empty shells.
        by_id = {r.scenario_id: r for r in report.scenarios}

        assess = by_id["assess-json"].legacy
        assert assess is not None
        document = json.loads(assess.invocations[0].stdout)
        assert document["namespace"] == "payments"
        assert document["workloads_scanned"] == 1

        apply_file = by_id["apply-file"].legacy
        assert apply_file is not None and apply_file.journal is not None
        assert apply_file.journal["version"] == 3
        assert apply_file.journal["operations"][0]["state"] == "applied"
        create = [c for c in apply_file.api_calls if c.method == "create_namespaced_network_policy"]
        assert len(create) == 1

        denied = by_id["generate-denied"].legacy
        assert denied is not None
        assert denied.invocations[0].exit_code == 1

        rollback = by_id["rollback"].legacy
        assert rollback is not None
        assert "Rolled back ledger to revision 3." in rollback.invocations[0].stdout

    def test_capture_is_deterministic(self, scenarios: list[Scenario]) -> None:
        scenario = next(s for s in scenarios if s.id == "apply-file")
        driver = LegacyDriver()
        first = driver.run(scenario)
        second = driver.run(scenario)
        assert first.digest() == second.digest(), (
            "the capture must be reproducible or golden comparison is noise"
        )


class _EchoGoDriver(GoDriver):
    """Test double that replays the legacy observation: the perfect migration."""

    def run(self, scenario: Scenario, legacy: Observation) -> Observation:
        return legacy


class _PerturbingGoDriver(GoDriver):
    """Test double that changes one field: a field-level divergence."""

    def run(self, scenario: Scenario, legacy: Observation) -> Observation:
        document = json.loads(legacy.model_dump_json())
        document["invocations"][0]["stdout"] = "go-path output"
        return Observation.model_validate(document)


class TestGoDriverComparison:
    def test_identical_go_output_reports_match(
        self, scenarios: list[Scenario], slices: list[Slice]
    ) -> None:
        scenario = next(s for s in scenarios if s.id == "assess-json")
        result = run_scenario(scenario, LegacyDriver(), {"assess-json": _EchoGoDriver()})
        assert result.status is Status.MATCH
        assert result.diffs == []
        assert result.go_digest == result.legacy_digest

    def test_divergent_go_output_reports_fields(
        self, scenarios: list[Scenario], slices: list[Slice]
    ) -> None:
        scenario = next(s for s in scenarios if s.id == "assess-json")
        drivers: dict[str, GoDriver] = {"assess-json": _PerturbingGoDriver()}
        result = run_scenario(scenario, LegacyDriver(), drivers)
        assert result.status is Status.DIVERGENT
        assert [(d.path, d.kind.value) for d in result.diffs] == [
            ("invocations[0].stdout", "value")
        ]
        assert result.diffs[0].go == "go-path output"

    def test_scenario_without_registered_driver_is_unmigrated(
        self, scenarios: list[Scenario]
    ) -> None:
        scenario = next(s for s in scenarios if s.id == "assess-json")
        result = run_scenario(scenario, LegacyDriver(), {})
        assert result.status is Status.UNMIGRATED
