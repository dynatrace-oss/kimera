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

from pathlib import Path
from typing import Any

from tests.environment_guard.support import load_contract_module

RAW_WRITE_SOURCE = """\
def raw_write(client):
    client.v1.patch_namespaced_deployment("example-deployment", {"spec": {}})
    client.rbac_v1.create_namespaced_role("example", {"rules": []})
"""

SUBPROCESS_WRITE_SOURCE = """\
def rollback_write(run_command):
    run_command(["kubectl", "rollout", "undo", "deployment/example-deployment"])
"""

SERVER_DRY_RUN_SOURCE = """\
def admission_write(client):
    client.v1.create_namespaced_pod("example", {"metadata": {"name": "example"}}, dry_run="All")
"""


def write_source_tree(root: Path) -> Path:
    package = root / "src" / "kimera" / "container"
    package.mkdir(parents=True)
    (root / "src" / "kimera" / "__init__.py").write_text("", encoding="utf-8")
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "raw_writes.py").write_text(RAW_WRITE_SOURCE, encoding="utf-8")
    (package / "rollback.py").write_text(SUBPROCESS_WRITE_SOURCE, encoding="utf-8")
    (package / "admission.py").write_text(SERVER_DRY_RUN_SOURCE, encoding="utf-8")
    return root / "src"


def site_text(site: Any) -> str:
    parts = [site.describe(), repr(site)]
    classification = getattr(site, "classification", "")
    write_mechanism = getattr(site, "write_mechanism", "")
    parts.extend((str(classification), str(write_mechanism)))
    return " ".join(parts).lower()


def test_inventory_drift_fails_validation(tmp_path: Path) -> None:
    checker = load_contract_module("tests.policy.mutation_entry_point_checker")
    src_root = write_source_tree(tmp_path)

    sites = checker.scan_tree(src_root, "kimera")
    unclassified, stale = checker.diff_inventory(sites, [])
    descriptions = [site.describe() for site in unclassified]
    searchable = [site_text(site) for site in unclassified]

    assert stale == []
    assert any("raw_write" in description for description in descriptions)
    assert any("patch_namespaced_deployment" in description for description in descriptions)
    assert any("create_namespaced_role" in description for description in descriptions)
    assert any("kubectl" in text and "rollout" in text and "undo" in text for text in searchable), (
        "kubectl rollout undo writes must be inventoried"
    )
    assert any(
        "create_namespaced_pod" in text and ("dry_run" in text or "server-dry-run" in text)
        for text in searchable
    ), "server-side dry-run calls must be distinguished from persisted creates"

    extra_entries = [
        {
            "module": "kimera.container.removed",
            "qualname": "removed_write",
            "target": "create_namespaced_pod",
        }
    ]
    unclassified_with_extra, stale_with_extra = checker.diff_inventory(sites, extra_entries)
    assert unclassified_with_extra
    assert stale_with_extra == extra_entries
