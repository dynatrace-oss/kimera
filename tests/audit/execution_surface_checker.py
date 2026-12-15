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

"""Static execution-surface scanner.

Parses Python source with ``ast`` and reports call sites of execution
primitives: subprocess spawning, os-level exec/spawn, dynamic evaluation,
dynamic imports, and Kubernetes pod-exec API calls. Never imports or
executes the analyzed code.
"""

import ast
from dataclasses import dataclass
from pathlib import Path

_SUBPROCESS_FUNCS = frozenset(
    {
        "run",
        "Popen",
        "call",
        "check_call",
        "check_output",
        "getoutput",
        "getstatusoutput",
    }
)
_OS_EXEC_FUNCS = frozenset(
    {
        "system",
        "popen",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "posix_spawn",
        "posix_spawnp",
    }
)
_POD_EXEC_METHODS = frozenset(
    {
        "connect_get_namespaced_pod_exec",
        "connect_post_namespaced_pod_exec",
    }
)
_DYNAMIC_BUILTINS = frozenset({"eval", "exec", "__import__"})


@dataclass(frozen=True)
class Site:
    """One execution-primitive call site."""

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
    """Scan one Python source string for execution-primitive call sites."""
    tree = ast.parse(source)
    subprocess_names, os_names, importlib_names, from_imports = _import_aliases(tree)
    sites: list[Site] = []
    _visit(tree, module, [], subprocess_names, os_names, importlib_names, from_imports, sites)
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


def _import_aliases(
    tree: ast.Module,
) -> tuple[set[str], set[str], set[str], dict[str, str]]:
    """Resolve local names for subprocess/os/importlib and from-imports."""
    subprocess_names: set[str] = set()
    os_names: set[str] = set()
    importlib_names: set[str] = set()
    from_imports: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                if alias.name == "subprocess" or alias.name.startswith("subprocess."):
                    subprocess_names.add(local)
                if alias.name == "os":
                    os_names.add(local)
                if alias.name == "importlib":
                    importlib_names.add(local)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                local = alias.asname or alias.name
                if node.module == "subprocess" and alias.name in _SUBPROCESS_FUNCS:
                    from_imports[local] = f"subprocess.{alias.name}"
                elif node.module == "os" and alias.name in _OS_EXEC_FUNCS:
                    from_imports[local] = f"os.{alias.name}"
                elif node.module == "importlib" and alias.name == "import_module":
                    from_imports[local] = "importlib.import_module"
    return subprocess_names, os_names, importlib_names, from_imports


def _visit(
    node: ast.AST,
    module: str,
    scope: list[str],
    subprocess_names: set[str],
    os_names: set[str],
    importlib_names: set[str],
    from_imports: dict[str, str],
    sites: list[Site],
) -> None:
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            _visit(
                child,
                module,
                [*scope, child.name],
                subprocess_names,
                os_names,
                importlib_names,
                from_imports,
                sites,
            )
        elif isinstance(child, ast.Attribute) and child.attr in _POD_EXEC_METHODS:
            # The method object escaping into stream() is the exec channel,
            # so a bare reference is a surface even without a direct call.
            qualname = ".".join(scope) if scope else "<module>"
            sites.append(
                Site(
                    module=module,
                    qualname=qualname,
                    target="kubernetes.pod_exec",
                    lineno=child.lineno,
                )
            )
            _visit(
                child,
                module,
                scope,
                subprocess_names,
                os_names,
                importlib_names,
                from_imports,
                sites,
            )
        elif isinstance(child, ast.Call):
            target = _resolve_call(child, subprocess_names, os_names, importlib_names, from_imports)
            if target:
                qualname = ".".join(scope) if scope else "<module>"
                sites.append(
                    Site(module=module, qualname=qualname, target=target, lineno=child.lineno)
                )
            _visit(
                child,
                module,
                scope,
                subprocess_names,
                os_names,
                importlib_names,
                from_imports,
                sites,
            )
        else:
            _visit(
                child,
                module,
                scope,
                subprocess_names,
                os_names,
                importlib_names,
                from_imports,
                sites,
            )


def _resolve_call(
    call: ast.Call,
    subprocess_names: set[str],
    os_names: set[str],
    importlib_names: set[str],
    from_imports: dict[str, str],
) -> str | None:
    func = call.func
    if isinstance(func, ast.Name):
        if func.id in from_imports:
            return from_imports[func.id]
        if func.id in _DYNAMIC_BUILTINS:
            return func.id
        return None
    if isinstance(func, ast.Attribute):
        if isinstance(func.value, ast.Name):
            base = func.value.id
            if base in subprocess_names and func.attr in _SUBPROCESS_FUNCS:
                return f"subprocess.{func.attr}"
            if base in os_names and func.attr in _OS_EXEC_FUNCS:
                return f"os.{func.attr}"
            if base in importlib_names and func.attr == "import_module":
                return "importlib.import_module"
    return None


def diff_inventory(sites: list[Site], entries: list[dict]) -> tuple[list[Site], list[dict]]:
    """Compare scanned sites against inventory entries.

    Returns ``(unclassified, stale)``: sites with no inventory entry and
    entries matching no site. Matching is by (module, qualname, target)
    with per-group occurrence counts.
    """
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
        expected = len(entry_groups.get(key, []))
        unclassified.extend(group[expected:])
    for key, entry_group in entry_groups.items():
        found = len(site_groups.get(key, []))
        stale.extend(entry_group[found:])
    return unclassified, stale
