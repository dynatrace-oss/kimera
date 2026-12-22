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

"""Drift check for Kubernetes mutation call sites in src/kimera.

Fails when a new write-verb call site is not in the inventory or when an
inventory entry no longer matches the source. Pure static analysis.
"""

import json
from pathlib import Path

from tests.policy.mutation_entry_point_checker import diff_inventory, scan_source, scan_tree

REPO_ROOT = Path(__file__).resolve().parents[2]
INVENTORY_PATH = Path(__file__).parent / "mutation_entry_points.json"

SYNTHETIC_MUTATION = """\
def inject(k8s):
    k8s.apps_v1.patch_namespaced_deployment("deploy", {"x": 1})
"""

SYNTHETIC_CLEAN = """\
def read(k8s):
    k8s.apps_v1.list_namespaced_deployment("default")
"""


def load_sites() -> list[dict]:
    sites = json.loads(INVENTORY_PATH.read_text(encoding="utf-8"))["sites"]
    assert isinstance(sites, list)
    return sites


class TestMutationEntryPointDrift:
    """Drift detection against the real source tree."""

    def test_no_unclassified_mutation_sites(self) -> None:
        sites = scan_tree(REPO_ROOT / "src", "kimera")
        entries = load_sites()
        unclassified, stale = diff_inventory(sites, entries)
        messages = [f"UNCLASSIFIED mutation site: {site.describe()}" for site in unclassified] + [
            f"STALE inventory entry: {e['module']}::{e['qualname']} {e['target']} matches no site"
            for e in stale
        ]
        assert not messages, "\n".join(messages)

    def test_inventory_covers_every_scanned_site(self) -> None:
        sites = scan_tree(REPO_ROOT / "src", "kimera")
        entries = load_sites()
        unclassified, _ = diff_inventory(sites, entries)
        assert len(sites) - len(unclassified) == len(entries)


class TestCheckerSyntheticInputs:
    """Checker logic against synthetic source strings."""

    def test_mutation_call_is_detected(self) -> None:
        sites = scan_source(SYNTHETIC_MUTATION, "synthetic.mod")
        assert [(s.qualname, s.target) for s in sites] == [
            ("inject", "patch_namespaced_deployment")
        ]

    def test_read_call_is_ignored(self) -> None:
        assert scan_source(SYNTHETIC_CLEAN, "synthetic.mod") == []

    def test_kubectl_server_dry_run_is_classified(self) -> None:
        source = (
            "import subprocess\n\n\ndef check():\n"
            "    subprocess.run(['kubectl', 'delete', 'pod', 'x', '--dry-run=server'])\n"
        )
        sites = scan_source(source, "synthetic.mod")
        assert [(site.target, site.classification) for site in sites] == [
            ("kubectl.delete", "server-dry-run")
        ]

    def test_kubectl_client_dry_run_is_not_a_write(self) -> None:
        source = (
            "import subprocess\n\n\ndef check():\n"
            "    subprocess.run(['kubectl', 'delete', 'pod', 'x', '--dry-run=client'])\n"
        )
        assert scan_source(source, "synthetic.mod") == []

    def test_run_command_client_dry_run_is_not_a_write(self) -> None:
        source = (
            "def check(run_command):\n"
            "    run_command(cmd=['kubectl', 'rollout', 'undo', 'deployment/x'], dry_run=True)\n"
        )
        assert scan_source(source, "synthetic.mod") == []

    def test_client_factory_alias_and_keyword_argv_are_detected(self) -> None:
        source = (
            "import subprocess\n"
            "from kubernetes import client\n\n\n"
            "def writes():\n"
            "    core = client.CoreV1Api()\n"
            "    core.create_namespaced_config_map('n', {})\n"
            "    subprocess.run(args=['kubectl', 'rollout', 'undo', 'deployment/x'])\n"
        )
        sites = scan_source(source, "synthetic.mod")
        assert [(site.target, site.write_mechanism) for site in sites] == [
            ("create_namespaced_config_map", "raw-api"),
            ("kubectl.rollout.undo", "kubectl-subprocess"),
        ]

    def test_diff_flags_unclassified_and_stale(self) -> None:
        sites = scan_source(SYNTHETIC_MUTATION, "synthetic.mod")
        unclassified, stale = diff_inventory(sites, [])
        assert len(unclassified) == 1 and stale == []
        entries = [
            {
                "module": "synthetic.mod",
                "qualname": "inject",
                "target": "patch_namespaced_deployment",
            },
            {
                "module": "gone.mod",
                "qualname": "missing",
                "target": "create_namespaced_pod",
            },
        ]
        unclassified, stale = diff_inventory(sites, entries)
        assert unclassified == [] and len(stale) == 1
