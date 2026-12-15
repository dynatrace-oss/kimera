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

"""Drift check for execution surfaces in src/kimera.

Fails when a new unclassified execution site appears or when an inventory
entry no longer matches the source. Pure static analysis: the product is
read as data and never imported.
"""

import json
from pathlib import Path

import pytest

from tests.audit.execution_surface_checker import diff_inventory, scan_source, scan_tree

REPO_ROOT = Path(__file__).resolve().parents[2]
INVENTORY_PATH = Path(__file__).parent / "execution_surface_inventory.json"

SYNTHETIC_UNCLASSIFIED = """\
import subprocess


def cleanup():
    subprocess.run(["kubectl", "delete", "pod", "x"])
"""

SYNTHETIC_MIXED = """\
import os
from subprocess import check_output
import importlib


def one():
    os.system("id")


def two():
    check_output(["ls"])


def three():
    importlib.import_module("foo")


def four():
    eval("1 + 1")


def five():
    exec("pass")


def six():
    __import__("bar")
"""

SYNTHETIC_POD_EXEC = """\
def run(api, stream):
    stream(api.connect_get_namespaced_pod_exec, name="p")
"""

SYNTHETIC_CLEAN = """\
import json


def parse(data):
    return json.loads(data)
"""


def load_inventory() -> list[dict]:
    sites = json.loads(INVENTORY_PATH.read_text(encoding="utf-8"))["sites"]
    assert isinstance(sites, list)
    return sites


class TestExecutionSurfaceDrift:
    """Drift detection against the real source tree."""

    def test_no_unclassified_execution_surfaces(self) -> None:
        sites = scan_tree(REPO_ROOT / "src", "kimera")
        entries = load_inventory()
        unclassified, stale = diff_inventory(sites, entries)
        messages = [
            f"UNCLASSIFIED execution surface: {site.describe()}" for site in unclassified
        ] + [
            "STALE inventory entry: "
            f"{e['module']}::{e['qualname']} {e['target']} matches no site in the source"
            for e in stale
        ]
        assert not messages, "\n".join(messages)

    def test_inventory_covers_every_scanned_site(self) -> None:
        sites = scan_tree(REPO_ROOT / "src", "kimera")
        entries = load_inventory()
        unclassified, _ = diff_inventory(sites, entries)
        assert len(sites) - len(unclassified) == len(entries)


class TestCheckerSyntheticInputs:
    """Checker logic against synthetic source strings, never the product."""

    def test_unclassified_subprocess_call_is_detected(self) -> None:
        sites = scan_source(SYNTHETIC_UNCLASSIFIED, "synthetic.mod")
        assert [(s.qualname, s.target) for s in sites] == [("cleanup", "subprocess.run")]

    def test_all_primitive_kinds_are_detected(self) -> None:
        sites = scan_source(SYNTHETIC_MIXED, "synthetic.mod")
        targets = {(s.qualname, s.target) for s in sites}
        assert targets == {
            ("one", "os.system"),
            ("two", "subprocess.check_output"),
            ("three", "importlib.import_module"),
            ("four", "eval"),
            ("five", "exec"),
            ("six", "__import__"),
        }

    def test_pod_exec_method_reference_is_detected(self) -> None:
        sites = scan_source(SYNTHETIC_POD_EXEC, "synthetic.mod")
        assert [(s.qualname, s.target) for s in sites] == [("run", "kubernetes.pod_exec")]

    def test_clean_source_yields_no_sites(self) -> None:
        assert scan_source(SYNTHETIC_CLEAN, "synthetic.mod") == []

    def test_method_qualnames_include_class(self) -> None:
        source = "import subprocess\n\n\nclass Runner:\n    def go(self):\n        subprocess.Popen(['x'])\n"
        sites = scan_source(source, "synthetic.mod")
        assert [(s.qualname, s.target) for s in sites] == [("Runner.go", "subprocess.Popen")]

    def test_diff_flags_unclassified_and_stale(self) -> None:
        sites = scan_source(SYNTHETIC_UNCLASSIFIED, "synthetic.mod")
        unclassified, stale = diff_inventory(sites, [])
        assert len(unclassified) == 1 and stale == []
        entries = [
            {"module": "gone.mod", "qualname": "missing", "target": "os.system"},
            {"module": "synthetic.mod", "qualname": "cleanup", "target": "subprocess.run"},
        ]
        unclassified, stale = diff_inventory(sites, entries)
        assert unclassified == [] and len(stale) == 1

    def test_diff_flags_extra_occurrence_in_same_function(self) -> None:
        source = (
            "import subprocess\n\n\ndef f():\n"
            "    subprocess.run(['a'])\n    subprocess.run(['b'])\n"
        )
        sites = scan_source(source, "synthetic.mod")
        entries = [{"module": "synthetic.mod", "qualname": "f", "target": "subprocess.run"}]
        unclassified, stale = diff_inventory(sites, entries)
        assert len(unclassified) == 1 and stale == []


if __name__ == "__main__":
    pytest.main([__file__, "-q"])
