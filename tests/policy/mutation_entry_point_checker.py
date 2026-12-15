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

"""Static scanner for Kubernetes mutation call sites.

Parses Python source with ``ast`` and reports every call site of a
Kubernetes write-verb API method. Never imports or executes the analyzed
code.
"""

import ast
from dataclasses import dataclass
from pathlib import Path

# Kubernetes client write verbs. A new write path that does not go through
# one of these names is not a Kubernetes object mutation.
_MUTATION_METHODS = frozenset(
    {
        "patch_namespaced_deployment",
        "create_namespaced_network_policy",
        "delete_namespaced_network_policy",
        "create_namespaced_daemon_set",
        "delete_namespaced_daemon_set",
        "create_namespaced_service_account",
        "delete_namespaced_service_account",
        "create_cluster_role",
        "create_cluster_role_binding",
        "delete_cluster_role",
        "delete_cluster_role_binding",
        "create_namespaced_role",
        "create_namespaced_role_binding",
        "delete_namespaced_role",
        "delete_namespaced_role_binding",
        "create_namespaced_pod",
        "delete_namespaced_pod",
        "patch_namespace",
        "delete_collection_namespaced_event",
    }
)


@dataclass(frozen=True)
class Site:
    """One Kubernetes write-verb call site."""

    module: str
    qualname: str
    target: str
    lineno: int

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.module, self.qualname, self.target)

    def describe(self) -> str:
        return f"{self.module}::{self.qualname} calls {self.target} (line {self.lineno})"


def scan_source(source: str, module: str) -> list[Site]:
    """Scan one Python source string for mutation write-verb call sites."""
    tree = ast.parse(source)
    sites: list[Site] = []
    _visit(tree, module, [], sites)
    return sites


def scan_tree(src_root: Path, package: str) -> list[Site]:
    """Scan every ``*.py`` file under ``src_root/package``."""
    root = src_root / package
    sites: list[Site] = []
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(src_root)
        module = ".".join(rel.with_suffix("").parts)
        sites.extend(scan_source(path.read_text(encoding="utf-8"), module))
    return sites


def _visit(node: ast.AST, module: str, scope: list[str], sites: list[Site]) -> None:
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            _visit(child, module, [*scope, child.name], sites)
        elif isinstance(child, ast.Call) and _mutation_target(child.func):
            qualname = ".".join(scope) if scope else "<module>"
            sites.append(
                Site(module=module, qualname=qualname, target=child.func.attr, lineno=child.lineno)
            )
            _visit(child, module, scope, sites)
        else:
            _visit(child, module, scope, sites)


def _mutation_target(func: ast.expr) -> bool:
    return isinstance(func, ast.Attribute) and func.attr in _MUTATION_METHODS


def diff_inventory(sites: list[Site], entries: list[dict]) -> tuple[list[Site], list[dict]]:
    """Compare scanned sites against inventory entries by (module, qualname, target)."""
    site_groups: dict[tuple[str, str, str], list[Site]] = {}
    for site in sites:
        site_groups.setdefault(site.key, []).append(site)

    entry_groups: dict[tuple[str, str, str], list[dict]] = {}
    for entry in entries:
        entry_groups.setdefault((entry["module"], entry["qualname"], entry["target"]), []).append(
            entry
        )

    unclassified: list[Site] = []
    stale: list[dict] = []
    for key, group in site_groups.items():
        unclassified.extend(group[len(entry_groups.get(key, [])) :])
    for key, entry_group in entry_groups.items():
        stale.extend(entry_group[len(site_groups.get(key, [])) :])
    return unclassified, stale
