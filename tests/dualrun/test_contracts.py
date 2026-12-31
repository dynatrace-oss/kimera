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

"""Frozen-contract verification: CRD API schemas, the CLI output contract and
the Dynatrace provider contract show no drift against their versioned
snapshots, and the drift detector fires on mutated copies (negative control).
"""

import json
import shutil
from pathlib import Path

import pytest
from dualrun import contracts
from dualrun.drivers import LegacyDriver
from dualrun.harness import FIXTURES_DIR, capture_golden
from dualrun.scenarios import Scenario, load_scenarios

REPO_ROOT = Path(__file__).resolve().parents[2]
SNAPSHOTS = FIXTURES_DIR.parent / "contracts"


@pytest.fixture(scope="module")
def scenarios() -> list[Scenario]:
    return load_scenarios(FIXTURES_DIR / "scenarios.yaml")


class TestSnapshotsAreVersioned:
    @pytest.mark.parametrize("name", ["crd-api", "cli-output", "dynatrace-provider"])
    def test_snapshot_carries_version_and_provenance(self, name: str) -> None:
        path = contracts.snapshot_path(SNAPSHOTS, name)
        document = json.loads(path.read_text())
        assert document["contract"] == name
        assert document["version"], "a frozen contract carries an explicit version"
        assert document["frozen_at_commit"]
        assert document["frozen_at_date"]


class TestNoDrift:
    def test_crd_schemas_show_no_drift(self) -> None:
        drift = contracts.check_crd_contract(
            contracts.snapshot_path(SNAPSHOTS, "crd-api"), REPO_ROOT / "controller"
        )
        assert drift == [], f"CRD API contract drift: {drift}"

    def test_cli_surface_shows_no_drift(self) -> None:
        drift = contracts.check_cli_contract(contracts.snapshot_path(SNAPSHOTS, "cli-output"))
        assert drift == [], f"CLI output contract drift: {drift}"

    def test_dynatrace_provider_shows_no_drift(self) -> None:
        drift = contracts.check_dynatrace_contract(
            contracts.snapshot_path(SNAPSHOTS, "dynatrace-provider")
        )
        assert drift == [], f"Dynatrace provider contract drift: {drift}"

    def test_golden_captures_show_no_drift(self, scenarios: list[Scenario]) -> None:
        driver = LegacyDriver()
        drifted: list[str] = []
        for scenario in scenarios:
            golden_path = contracts.golden_path(SNAPSHOTS, scenario.id)
            assert golden_path.is_file(), f"missing golden capture for {scenario.id}"
            golden = json.loads(golden_path.read_text())
            live = capture_golden(driver.run(scenario))
            if live != golden:
                drifted.append(scenario.id)
        assert not drifted, f"legacy CLI output drifted from the frozen goldens: {drifted}"


class TestDriftDetectorFires:
    def test_crd_drift_detection_fires(self, tmp_path: Path) -> None:
        live = tmp_path / "controller"
        source = REPO_ROOT / "controller" / "config" / "crd" / "bases"
        target = live / "config" / "crd" / "bases"
        target.mkdir(parents=True)
        for schema in source.iterdir():
            shutil.copy(schema, target / schema.name)
        # Mutate one schema: an added enum value is a contract change.
        victim = target / "validation.kimera.dev_validationruns.yaml"
        victim.write_text(victim.read_text() + "\n# drifted\n")
        drift = contracts.check_crd_contract(contracts.snapshot_path(SNAPSHOTS, "crd-api"), live)
        assert any("validationruns" in entry for entry in drift)

    def test_crd_missing_schema_fires(self, tmp_path: Path) -> None:
        live = tmp_path / "controller"
        (live / "config" / "crd" / "bases").mkdir(parents=True)
        drift = contracts.check_crd_contract(contracts.snapshot_path(SNAPSHOTS, "crd-api"), live)
        assert drift, "an empty schema directory must report drift"

    def test_cli_drift_detection_fires(self, tmp_path: Path) -> None:
        document = json.loads(contracts.snapshot_path(SNAPSHOTS, "cli-output").read_text())
        document["commands"]["assess"]["options"].append(
            {"name": "--injected", "required": False, "is_flag": True}
        )
        mutated = tmp_path / "cli-output.json"
        mutated.write_text(json.dumps(document))
        drift = contracts.check_cli_contract(mutated)
        assert any("assess" in entry for entry in drift)

    def test_mcp_drift_detection_fires(self, tmp_path: Path) -> None:
        document = json.loads(contracts.snapshot_path(SNAPSHOTS, "cli-output").read_text())
        tool = sorted(document["mcp_tools"])[0]
        document["mcp_tools"][tool]["description"] = "mutated description"
        mutated = tmp_path / "cli-output-mcp.json"
        mutated.write_text(json.dumps(document))
        drift = contracts.check_cli_contract(mutated)
        assert any(tool in entry and "mcp tool" in entry for entry in drift)

    def test_group_drift_detection_fires(self, tmp_path: Path) -> None:
        document = json.loads(contracts.snapshot_path(SNAPSHOTS, "cli-output").read_text())
        namespace = next(
            entry for entry in document["group"]["options"] if entry["name"] == "namespace"
        )
        namespace["type"] = "MutatedParamType"
        mutated = tmp_path / "cli-output-group.json"
        mutated.write_text(json.dumps(document))
        drift = contracts.check_cli_contract(mutated)
        assert any("group changed" in entry and ".type" in entry for entry in drift)

    def test_removed_root_param_fires(self, tmp_path: Path) -> None:
        document = json.loads(contracts.snapshot_path(SNAPSHOTS, "cli-output").read_text())
        document["group"]["options"] = [
            entry for entry in document["group"]["options"] if entry["name"] != "namespace"
        ]
        mutated = tmp_path / "cli-output-group-removed.json"
        mutated.write_text(json.dumps(document))
        drift = contracts.check_cli_contract(mutated)
        assert any("group changed" in entry for entry in drift)

    def test_non_primitive_default_change_fires(self, tmp_path: Path) -> None:
        document = json.loads(contracts.snapshot_path(SNAPSHOTS, "cli-output").read_text())
        sentinel_entry = next(
            entry
            for entry in document["group"]["options"]
            if isinstance(entry["default"], dict) and "constant" in entry["default"]
        )
        sentinel_entry["default"] = {"sequence": ["some", "other", "default"]}
        mutated = tmp_path / "cli-output-default.json"
        mutated.write_text(json.dumps(document))
        drift = contracts.check_cli_contract(mutated)
        assert any("group changed" in entry and "default" in entry for entry in drift)

    def test_non_primitive_default_to_none_fires(self, tmp_path: Path) -> None:
        document = json.loads(contracts.snapshot_path(SNAPSHOTS, "cli-output").read_text())
        sentinel_entry = next(
            entry
            for entry in document["group"]["options"]
            if isinstance(entry["default"], dict) and "constant" in entry["default"]
        )
        sentinel_entry["default"] = None
        mutated = tmp_path / "cli-output-default-none.json"
        mutated.write_text(json.dumps(document))
        drift = contracts.check_cli_contract(mutated)
        assert any("group changed" in entry and "default" in entry for entry in drift)

    def test_dynatrace_drift_detection_fires(self, tmp_path: Path) -> None:
        document = json.loads(contracts.snapshot_path(SNAPSHOTS, "dynatrace-provider").read_text())
        document["vocabularies"]["evidence_kinds"].append("injected_kind")
        mutated = tmp_path / "dynatrace-provider.json"
        mutated.write_text(json.dumps(document))
        drift = contracts.check_dynatrace_contract(mutated)
        assert any("evidence_kinds" in entry for entry in drift)


class TestGroupAndDefaultFreezing:
    """Positive controls: the freeze pins the root group and non-primitive defaults."""

    def test_frozen_contract_pins_the_root_group(self) -> None:
        document = json.loads(contracts.snapshot_path(SNAPSHOTS, "cli-output").read_text())
        names = {entry["name"] for entry in document["group"]["options"]}
        assert {
            "version",
            "namespace",
            "profile",
            "environment_profile",
            "approval",
            "debug",
            "dry_run",
            "verbose",
            "non_interactive",
            "assume_yes",
        } <= names, f"root params missing from the frozen contract: {names}"

    def test_group_entry_cannot_collide_with_commands(self) -> None:
        document = json.loads(contracts.snapshot_path(SNAPSHOTS, "cli-output").read_text())
        assert "group" not in document["commands"]

    def test_sentinel_defaults_are_pinned_as_constants_not_null(self) -> None:
        surface = contracts.derive_cli_surface()
        sentinel_entries = [
            entry
            for entry in surface["group"]["options"]
            if isinstance(entry["default"], dict) and entry["default"].get("constant")
        ]
        assert sentinel_entries, "flag defaults must pin their enum constant representation"
        for entry in sentinel_entries:
            assert entry["default"]["constant"] == "Sentinel.UNSET"

    def test_default_representation_never_carries_memory_addresses(self) -> None:
        surface = contracts.derive_cli_surface()
        encoded = json.dumps(surface)
        assert "0x" not in encoded, "a memory-address-dependent repr entered the contract"
