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

"""Scenario-registry and slice-registry validation, including the binding to
the actual TICKET fixture set in tests/baseline."""

import subprocess
import sys
from functools import cache
from pathlib import Path

import pytest
from dualrun.harness import FIXTURES_DIR
from dualrun.scenarios import Scenario, load_scenarios
from dualrun.slices import Slice, load_slices

REPO_ROOT = Path(__file__).resolve().parents[2]


@cache
def collected_baseline_test_ids() -> frozenset[str]:
    """Collect the real TICKET test IDs with pytest itself.

    The harness's coverage claim is only honest when the fixture set is
    enumerated by the same test runner that executes it.
    """
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "tests/baseline",
            "--collect-only",
            "-q",
            "--no-cov",
            "-p",
            "no:cacheprovider",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    ids = frozenset(
        line.strip()
        for line in result.stdout.splitlines()
        if line.strip().startswith("tests/baseline/")
    )
    assert ids, f"no baseline tests collected:\n{result.stdout}"
    return ids


@pytest.fixture(scope="module")
def scenarios() -> list[Scenario]:
    return load_scenarios(FIXTURES_DIR / "scenarios.yaml")


@pytest.fixture(scope="module")
def slices() -> list[Slice]:
    return load_slices(FIXTURES_DIR.parent / "slices.yaml")


class TestBaselineCoverage:
    def test_every_kim002_fixture_maps_to_exactly_one_scenario(
        self, scenarios: list[Scenario]
    ) -> None:
        covered: dict[str, list[str]] = {}
        for scenario in scenarios:
            for test_id in scenario.baseline_tests:
                covered.setdefault(test_id, []).append(scenario.id)
        collected = collected_baseline_test_ids()
        missing = collected - covered.keys()
        duplicate = {tid: ids for tid, ids in covered.items() if len(ids) > 1}
        assert not missing, f"TICKET fixtures without a dual-run scenario: {sorted(missing)}"
        assert not duplicate, f"TICKET fixtures claimed by several scenarios: {duplicate}"

    def test_scenario_baseline_references_exist(self, scenarios: list[Scenario]) -> None:
        collected = collected_baseline_test_ids()
        stale = {
            test_id
            for scenario in scenarios
            for test_id in scenario.baseline_tests
            if test_id not in collected
        }
        assert not stale, f"scenarios reference unknown baseline tests: {sorted(stale)}"


class TestSliceRegistry:
    def test_every_scenario_slice_exists(
        self, scenarios: list[Scenario], slices: list[Slice]
    ) -> None:
        known = {s.id for s in slices}
        unknown = {scenario.slice for scenario in scenarios} - known
        assert not unknown, f"scenarios reference unknown slices: {sorted(unknown)}"

    def test_slice_ids_are_unique_and_ordered(self, slices: list[Slice]) -> None:
        ids = [s.id for s in slices]
        assert len(ids) == len(set(ids))
        orders = [s.order for s in slices]
        assert orders == sorted(orders), "slices.yaml must stay in migration order"

    def test_every_slice_names_contract_tests(self, slices: list[Slice]) -> None:
        for slice_ in slices:
            assert slice_.contract_tests, f"slice {slice_.id} names no contract tests"

    def test_every_slice_has_a_disposition(self, slices: list[Slice]) -> None:
        for slice_ in slices:
            assert slice_.disposition in {"migrate", "retain"}

    def test_conversion_wave_families_are_present_in_ticket_order(
        self, slices: list[Slice]
    ) -> None:
        # TICKET names this conversion order: API-first assessments first,
        # then inventory-plus-probe, then synthetic probes, then the boundary probe.
        family_order = [s.id for s in slices if s.kind == "validation-family"]
        assert family_order[:5] == [
            "missing-resource-limits",
            "host-namespace-sharing",
            "missing-network-policies",
            "dangerous-capabilities",
            "privileged-containers",
        ]
