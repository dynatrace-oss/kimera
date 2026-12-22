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

"""Static scanner contract for Kubernetes mutation call sites."""

from pathlib import Path

from tests.policy.mutation_entry_point_scanner import scan_mutation_source
from tests.policy.mutation_site import Site


def scan_source(source: str, module: str) -> list[Site]:
    """Scan one Python source string without importing or executing it."""
    return scan_mutation_source(source, module)


def scan_tree(src_root: Path, package: str) -> list[Site]:
    """Scan every ``*.py`` file under ``src_root/package``."""
    root = src_root / package
    sites: list[Site] = []
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(src_root)
        module = ".".join(rel.with_suffix("").parts)
        sites.extend(scan_source(path.read_text(encoding="utf-8"), module))
    return sites


def diff_inventory(sites: list[Site], entries: list[dict]) -> tuple[list[Site], list[dict]]:
    """Compare scanned sites against inventory entries by stable key and occurrence count."""
    site_groups: dict[tuple[str, str, str], list[Site]] = {}
    for site in sites:
        site_groups.setdefault(site.key, []).append(site)

    entry_groups: dict[tuple[str, str, str], list[dict]] = {}
    for entry in entries:
        key = (entry["module"], entry["qualname"], entry["target"])
        entry_groups.setdefault(key, []).append(entry)

    unclassified: list[Site] = []
    stale: list[dict] = []
    for key, group in site_groups.items():
        unclassified.extend(group[len(entry_groups.get(key, [])) :])
    for key, entry_group in entry_groups.items():
        stale.extend(entry_group[len(site_groups.get(key, [])) :])
    return unclassified, stale
