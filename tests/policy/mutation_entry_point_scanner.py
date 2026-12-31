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

import ast

from tests.policy.mutation_api_write_analysis import (
    direct_api_group,
    is_api_factory,
    is_kubernetes_write_method,
    receiver_name,
    server_dry_run_keyword,
    write_classification,
)
from tests.policy.mutation_boundaries import mutation_boundary
from tests.policy.mutation_kubectl_analysis import (
    OS_SHELL_FUNCS,
    SUBPROCESS_FUNCS,
    kubectl_write_classification,
    kubectl_write_target,
    literal_token,
    literal_tokens,
)
from tests.policy.mutation_scan_state import ScanScopes
from tests.policy.mutation_site import Site


def scan_mutation_source(source: str, module: str) -> list[Site]:
    tree = ast.parse(source)
    scanner = _MutationScanner(tree, module)
    scanner.visit(tree)
    return scanner.sites


class _MutationScanner(ast.NodeVisitor):
    def __init__(self, tree: ast.Module, module: str) -> None:
        self.module = module
        self.sites: list[Site] = []
        self.qualname_stack: list[str] = []
        self.scopes = ScanScopes()
        self.parents: dict[ast.AST, ast.AST] = {}
        self.subprocess_names: set[str] = set()
        self.os_names: set[str] = set()
        self.runner_names = {"run_command"}
        self.from_imports: dict[str, str] = {}
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                self.parents[child] = parent
        self._load_import_aliases(tree)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.qualname_stack.append(node.name)
        for statement in node.body:
            self.visit(statement)
        self.qualname_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            self.scopes.record_assignment(target, node.value)
            self.visit(target)
        self._visit_assignment_value(
            node.targets[0] if len(node.targets) == 1 else None, node.value
        )

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self.scopes.record_assignment(node.target, node.value)
        self.visit(node.target)
        if node.value is not None:
            self._visit_assignment_value(node.target, node.value)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if isinstance(node.target, ast.Name) and isinstance(node.op, ast.Add):
            self.scopes.extend_argv(node.target.id, literal_tokens(node.value))
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        self._record_command_mutation(node)
        self._scan_dynamic_write(node)
        self._scan_kubectl_write(node)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        self._scan_raw_api_write(node)
        self.generic_visit(node)

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self.qualname_stack.append(node.name)
        self.scopes.push()
        for statement in node.body:
            self.visit(statement)
        self.scopes.pop()
        self.qualname_stack.pop()

    def _visit_assignment_value(self, target: ast.expr | None, value: ast.expr) -> None:
        logical_name = (
            target.id if isinstance(target, ast.Name) and not self.qualname_stack else None
        )
        # Factory assignments name the lambdas that close over raw client methods.
        if logical_name is not None:
            self.qualname_stack.append(logical_name)
        self.visit(value)
        if logical_name is not None:
            self.qualname_stack.pop()

    def _load_import_aliases(self, tree: ast.Module) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    if alias.name == "subprocess":
                        self.subprocess_names.add(local)
                    elif alias.name == "os":
                        self.os_names.add(local)
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    local = alias.asname or alias.name
                    if node.module == "subprocess" and alias.name in SUBPROCESS_FUNCS:
                        self.from_imports[local] = f"subprocess.{alias.name}"
                    elif node.module == "os" and alias.name in OS_SHELL_FUNCS:
                        self.from_imports[local] = f"os.{alias.name}"
                    elif (
                        alias.name == "run_command"
                        and node.module
                        and node.module.endswith("command")
                    ):
                        self.runner_names.add(local)

    def _record_command_mutation(self, node: ast.Call) -> None:
        if not isinstance(node.func, ast.Attribute) or not isinstance(node.func.value, ast.Name):
            return
        name = node.func.value.id
        if node.func.attr == "append" and node.args:
            self.scopes.extend_argv(name, (literal_token(node.args[0]),))
        elif node.func.attr == "extend" and node.args:
            self.scopes.extend_argv(name, literal_tokens(node.args[0]))

    def _scan_raw_api_write(self, node: ast.Attribute) -> None:
        if not is_kubernetes_write_method(node.attr):
            return
        group = self._api_group(node.value)
        receiver = receiver_name(node.value)
        api_factory = is_api_factory(node.value)
        if (
            group is None
            and receiver not in {"api"}
            and not receiver.endswith("_api")
            and not api_factory
        ):
            return
        parent = self.parents.get(node)
        call = parent if isinstance(parent, ast.Call) and parent.func is node else None
        self._add_site(
            node.attr,
            node.lineno,
            classification=write_classification(server_dry_run_keyword(call)),
            write_mechanism="raw-api",
            detail=f"api={group or receiver or 'factory'}",
        )

    def _scan_dynamic_write(self, node: ast.Call) -> None:
        if not isinstance(node.func, ast.Name):
            return
        verb = self.scopes.dynamic_writer(node.func.id)
        if verb is None:
            return
        classification = (
            "persisted-mutation|server-dry-run" if verb == "create" else "persisted-mutation"
        )
        self._add_site(
            f"kubernetes.dynamic.{verb}",
            node.lineno,
            classification=classification,
            write_mechanism="dynamic-api",
            detail="dynamic Kubernetes API method dispatch",
        )

    def _scan_kubectl_write(self, node: ast.Call) -> None:
        if not self._is_command_invocation(node) or self._fixed_client_dry_run(node):
            return
        command = self._command_argument(node)
        if command is None:
            return
        tokens = self._command_tokens(command)
        if tokens is None:
            return
        target = kubectl_write_target(tokens)
        classification = kubectl_write_classification(tokens)
        if target is None or classification is None:
            return
        self._add_site(
            target,
            node.lineno,
            classification=classification,
            write_mechanism="kubectl-subprocess",
            detail=target.removeprefix("kubectl.").replace(".", " "),
        )

    def _is_command_invocation(self, node: ast.Call) -> bool:
        func = node.func
        if isinstance(func, ast.Name):
            target = self.from_imports.get(func.id)
            return func.id in self.runner_names or bool(
                target and (target.startswith("subprocess.") or target.startswith("os."))
            )
        if not isinstance(func, ast.Attribute) or not isinstance(func.value, ast.Name):
            return False
        base = func.value.id
        return (
            func.attr == "run_command"
            or (base in self.subprocess_names and func.attr in SUBPROCESS_FUNCS)
            or (base in self.os_names and func.attr in OS_SHELL_FUNCS)
        )

    def _fixed_client_dry_run(self, node: ast.Call) -> bool:
        for keyword in node.keywords:
            if keyword.arg == "dry_run":
                return isinstance(keyword.value, ast.Constant) and keyword.value.value is True
        return False

    def _command_argument(self, node: ast.Call) -> ast.expr | None:
        if node.args:
            return node.args[0]
        for keyword in node.keywords:
            if keyword.arg in {"args", "cmd", "command"}:
                return keyword.value
        return None

    def _command_tokens(self, node: ast.expr) -> tuple[str | None, ...] | None:
        if isinstance(node, ast.Name):
            return self.scopes.argv(node.id)
        return literal_tokens(node)

    def _add_site(
        self,
        target: str,
        lineno: int,
        *,
        classification: str,
        write_mechanism: str,
        detail: str,
    ) -> None:
        qualname = ".".join(self.qualname_stack) if self.qualname_stack else "<module>"
        self.sites.append(
            Site(
                module=self.module,
                qualname=qualname,
                target=target,
                lineno=lineno,
                classification=classification,
                write_mechanism=write_mechanism,
                boundary=mutation_boundary(self.module),
                detail=detail,
            )
        )

    def _api_group(self, node: ast.expr) -> str | None:
        group = direct_api_group(node)
        if group is not None:
            return group
        if isinstance(node, ast.Name):
            return self.scopes.api_alias(node.id)
        return None
