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

"""Independent lexical sweep for execution primitives.

This module deliberately uses raw spelling rules rather than the semantic
scanner's enumeration logic. AST line ranges attribute Python hits to scopes
and distinguish string text from comments. A separate YAML parse extracts
ConfigMap data keys so shell-shaped values receive one hit per key.
"""

import ast
import hashlib
import json
import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

import yaml


class ScannerRowLike(Protocol):
    """Row attributes needed by the independent agreement check."""

    @property
    def stable_identity(self) -> str: ...

    @property
    def executable_kind(self) -> str: ...

    @property
    def locator(self) -> str: ...

    @property
    def detail(self) -> str: ...


@dataclass(frozen=True)
class LexicalHit:
    """One raw execution-primitive spelling."""

    file: str
    line: int
    family: str
    scope: str
    text: str

    def adjudication_key(self) -> tuple[str, int, str, str]:
        """Return the exact false-positive key."""
        digest = hashlib.sha256(self.text.encode("utf-8")).hexdigest()
        return (self.file, self.line, self.family, digest)


@dataclass(frozen=True)
class _ScopeRange:
    start: int
    end: int
    qualname: str


@dataclass(frozen=True)
class _PythonVectorClassLayout:
    constructor_generated: bool
    field_positions: dict[str, int]


_SUBPROCESS_RE = re.compile(
    r"\bsubprocess\.(?:run|Popen|call|check_call|check_output|getoutput|getstatusoutput)\s*\("
)
_CALL_RES = {
    "python-pod-exec-call": re.compile(r"(?<!\w)(?:[A-Za-z_]\w*\.)*exec_in_pod\s*\("),
    "python-run-command-call": re.compile(r"(?<!\w)(?:[A-Za-z_]\w*\.)*run_command\s*\("),
    "python-build-script-call": re.compile(r"(?<!\w)(?:[A-Za-z_]\w*\.)*build_script\s*\("),
    "python-create-pod-call": re.compile(r"(?<!\w)(?:[A-Za-z_]\w*\.)*create_namespaced_pod\s*\("),
    "python-guard-create-call": re.compile(
        r"(?<!\w)(?:[A-Za-z_]\w*\.)*create_guard_infrastructure_object\s*\("
    ),
}
_KUBECTL_LITERAL_RE = re.compile(r"['\"]kubectl['\"]")
_FIXED_COMMAND_VECTOR_RE = re.compile(r"['\"]command['\"]\s*:\s*\[\s*['\"]")
_COMMAND_PROBE_LITERAL_RE = re.compile(r"['\"]type['\"]\s*:\s*['\"]command['\"]")
_JSON_PATCH_APPLY_RE = re.compile(r"\bjsonpatch\.apply_patch\s*\(")
_GENERATED_VALIDATION_RE = re.compile(r"\bvalidate_exploit_yaml\s*\(")
_GENERATED_APPLICATION_RE = re.compile(r"\bapplier\.k8s\.patch_deployment\s*\(")
_SHELL_LITERAL_RE = re.compile(
    r"(/bin/sh|\bsh\s+-c\b|\bbash\s+-c\b|\bkimera_[a-z0-9_]+|\bDBSIZE\b"
    r"|\bnc\b|\bcurl\b|\bwget\b|\bnslookup\b|\bprintf\b|\becho\b|\bif\s*\[|\$\()"
)
_YAML_PAYLOAD_RE = re.compile(r"^\s*(?:run|script):\s*(?:[|>]|\S)")
_YAML_VECTOR_RE = re.compile(r"^\s*(?:command|args):")
_YAML_PATCH_VECTOR_RE = re.compile(r"^\s*path:\s*['\"]?/[^\s'\"]*(?:command|args)(?:/|\s|['\"]|$)")
_LEXICAL_SHELL_CONTROL_RE = re.compile(
    r"(&&|\|\||[;|`()]|\$\(|>>?|<<?|\\$|(?<!\S)!\s+\S"
    r"|\b(?:if|then|elif|else|fi|for|while|until|do|done|case|esac|function)\b)"
)
_LEXICAL_SHELL_INVOCATION_RE = re.compile(
    r"^(?:[A-Za-z_][A-Za-z0-9_]*=\S+\s+)*([a-z0-9_+./-]+)(?:\s+|$)"
)
_LEXICAL_WORKLOAD_KINDS = frozenset(
    {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet"}
)
_LEXICAL_WORKLOAD_MODEL_KINDS = {
    "V1Pod": "Pod",
    "V1Deployment": "Deployment",
    "V1StatefulSet": "StatefulSet",
    "V1DaemonSet": "DaemonSet",
    "V1Job": "Job",
    "V1CronJob": "CronJob",
    "V1ReplicaSet": "ReplicaSet",
}
_LEXICAL_WORKLOAD_STRUCTURE_MODELS = frozenset({"V1Container", "V1EphemeralContainer"})
_LEXICAL_CONSTRUCTOR_STRUCTURE_KEYS = frozenset(
    {"spec", "containers", "initContainers", "ephemeralContainers", "template"}
)
_LEXICAL_PROBE_TYPES = frozenset(
    {
        "writable",
        "path_exists",
        "capability_check",
        "port_open",
        "dns_resolve",
        "count_check",
        "file_content",
        "socket_check",
        "app_request",
        "command",
    }
)
_LEXICAL_PROBE_PAYLOAD_KEYS = frozenset(
    {
        "run",
        "host",
        "hosts",
        "port",
        "path",
        "paths",
        "url",
        "timeout",
        "label",
        "check",
        "field",
        "pattern",
        "threshold",
        "vulnerable_msg",
        "vulnerable_values",
        "all_nonzero",
        "max_body",
        "suffix",
    }
)


def sweep_repository(repo_root: Path) -> list[LexicalHit]:
    """Sweep Python source and execution YAML without semantic interpretation."""
    hits: list[LexicalHit] = []
    source_root = repo_root / "src" / "kimera"
    for path in sorted(source_root.rglob("*.py")):
        relative = path.relative_to(repo_root).as_posix()
        hits.extend(sweep_python_source(path.read_text(encoding="utf-8"), relative))
    for group in ("techniques", "exploits"):
        for path in sorted((source_root / "config" / group).glob("*.yaml")):
            relative = path.relative_to(repo_root).as_posix()
            hits.extend(sweep_yaml_source(path.read_text(encoding="utf-8"), relative))
    template_root = repo_root / "deploy" / "helm" / "kimera" / "templates"
    for path in sorted(template_root.glob("*.yaml")):
        relative = path.relative_to(repo_root).as_posix()
        hits.extend(sweep_yaml_source(path.read_text(encoding="utf-8"), relative))
    return hits


def sweep_python_source(source: str, relative: str) -> list[LexicalHit]:
    """Sweep one Python file for raw execution spellings."""
    tree = ast.parse(source)
    scopes = _python_scope_ranges(tree)
    string_lines = _python_string_lines(tree)
    hits: list[LexicalHit] = []
    for line_number, line in enumerate(source.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        scope = _scope_for_line(scopes, line_number)
        definitions = ("def ", "async def ")
        is_definition = stripped.startswith(definitions)

        def add(
            family: str,
            line_number: int = line_number,
            scope: str = scope,
            stripped: str = stripped,
        ) -> None:
            hits.append(
                LexicalHit(
                    file=relative,
                    line=line_number,
                    family=family,
                    scope=scope,
                    text=stripped,
                )
            )

        if _SUBPROCESS_RE.search(line):
            add("python-subprocess-call")
        for family, pattern in _CALL_RES.items():
            if not is_definition and pattern.search(line):
                add(family)
        if _KUBECTL_LITERAL_RE.search(line):
            add("python-kubectl-literal")
        if _FIXED_COMMAND_VECTOR_RE.search(line):
            add("python-fixed-command-vector")
        if _COMMAND_PROBE_LITERAL_RE.search(line):
            add("python-command-probe-literal")
        if _JSON_PATCH_APPLY_RE.search(line):
            add("python-json-patch-apply")
        if not is_definition and _GENERATED_VALIDATION_RE.search(line):
            add("python-generated-exploit-validation")
        if _GENERATED_APPLICATION_RE.search(line):
            add("python-generated-exploit-application")
        if line_number in string_lines and _SHELL_LITERAL_RE.search(line):
            add("python-shell-literal")
    hits.extend(_python_pod_vector_hits(source, tree, scopes, relative))
    hits.extend(_python_declared_vector_hits(source, tree, scopes, relative))
    hits.extend(_python_positional_vector_hits(source, tree, scopes, relative))
    hits.extend(_python_json_patch_vector_hits(source, tree, scopes, relative))
    hits.extend(_python_probe_shape_hits(source, tree, scopes, relative, hits))
    return hits


def _python_pod_vector_hits(
    source: str,
    tree: ast.Module,
    scopes: list[_ScopeRange],
    relative: str,
) -> list[LexicalHit]:
    """Find command-vector references inside visible workload constructors."""
    hits: list[LexicalHit] = []
    lines = source.splitlines()
    module_assignments = _python_named_assignments(tree)
    for function in ast.walk(tree):
        if not isinstance(function, ast.FunctionDef | ast.AsyncFunctionDef):
            continue

        def add_vector_hit(expression: ast.expr) -> None:
            line_number = expression.lineno
            hits.append(
                LexicalHit(
                    file=relative,
                    line=line_number,
                    family="python-workload-vector-reference",
                    scope=_scope_for_line(scopes, line_number),
                    text=lines[line_number - 1].strip(),
                )
            )

        local_assignments = _python_local_named_assignments(function)
        for node in ast.walk(function):
            if not isinstance(node, ast.Dict | ast.Call):
                continue
            entries = _python_resolved_mapping_entries(node, local_assignments, module_assignments)
            if (
                isinstance(node, ast.Call)
                and not entries
                and not _python_is_mutation_form_call(node)
            ):
                entries = {
                    keyword.arg: keyword.value
                    for keyword in node.keywords
                    if keyword.arg is not None
                }
            expression = None
            for key in ("command", "args"):
                candidate = entries.get(key)
                if candidate is not None and _python_indirect_vector_expression(candidate):
                    expression = candidate
                    break
            if expression is not None:
                add_vector_hit(expression)
        for node in _python_iter_scope_nodes(function):
            if isinstance(node, ast.Call):
                vector_method = _python_vector_method_call_item(
                    node, local_assignments, module_assignments
                )
                if vector_method is not None and _python_possibly_executable_vector(vector_method):
                    add_vector_hit(vector_method)
                for key, value in _python_resolved_mutation_call_items(
                    node, local_assignments, module_assignments
                ):
                    if key in {"command", "args"} and _python_possibly_executable_vector(value):
                        if not _python_literal_update_dict_item(node, value):
                            add_vector_hit(value)
        for _, targets, value in _python_assignment_nodes(function):
            for target in targets:
                for mutation_target in _python_iter_mutation_targets(target):
                    target_key = _python_resolved_vector_target_key(
                        mutation_target, local_assignments, module_assignments
                    )
                    if target_key in {"command", "args"} and _python_possibly_executable_vector(
                        value
                    ):
                        add_vector_hit(value)
    return hits


def _python_declared_vector_hits(
    source: str,
    tree: ast.Module,
    scopes: list[_ScopeRange],
    relative: str,
) -> list[LexicalHit]:
    hits: list[LexicalHit] = []
    lines = source.splitlines()
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        for statement in node.body:
            targets: list[ast.expr]
            if isinstance(statement, ast.AnnAssign):
                targets = [statement.target]
            elif isinstance(statement, ast.Assign):
                targets = list(statement.targets)
            else:
                continue
            vector_target = any(
                isinstance(target, ast.Name) and target.id in {"command", "args"}
                for target in targets
            )
            if isinstance(statement, ast.AnnAssign):
                vector_target = vector_target and _python_vector_annotation_shape(
                    statement.annotation
                )
            elif isinstance(statement, ast.Assign):
                vector_target = vector_target and _python_possibly_executable_vector(
                    statement.value
                )
            if vector_target:
                line_number = statement.lineno
                hits.append(
                    LexicalHit(
                        file=relative,
                        line=line_number,
                        family="python-workload-vector-reference",
                        scope=_scope_for_line(scopes, line_number),
                        text=lines[line_number - 1].strip(),
                    )
                )
    return hits


def _python_positional_vector_hits(
    source: str,
    tree: ast.Module,
    scopes: list[_ScopeRange],
    relative: str,
) -> list[LexicalHit]:
    hits: list[LexicalHit] = []
    lines = source.splitlines()
    layouts = _python_class_vector_layouts(tree)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        if any(isinstance(argument, ast.Starred) for argument in node.args):
            continue
        terminal = _python_call_name(node.func).rsplit(".", 1)[-1]
        layout = layouts.get(terminal)
        positions: dict[str, int] = {}
        if layout is not None and layout.constructor_generated:
            positions = layout.field_positions
        elif terminal == "CommandResult":
            positions = {"command": 0}
        for key in ("command", "args"):
            position = positions.get(key)
            if position is None or len(node.args) <= position:
                continue
            expression = node.args[position]
            if not _python_possibly_executable_vector(expression):
                continue
            line_number = expression.lineno
            hits.append(
                LexicalHit(
                    file=relative,
                    line=line_number,
                    family="python-workload-vector-reference",
                    scope=_scope_for_line(scopes, line_number),
                    text=lines[line_number - 1].strip(),
                )
            )
            break
    return hits


def _python_class_vector_layouts(tree: ast.Module) -> dict[str, _PythonVectorClassLayout]:
    layouts: dict[str, _PythonVectorClassLayout] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        generated = _python_is_dataclass(node) or any(
            _python_call_name(base).rsplit(".", 1)[-1] == "NamedTuple" for base in node.bases
        )
        positions: dict[str, int] = {}
        position = 0
        for statement in node.body:
            if not isinstance(statement, ast.AnnAssign) or not isinstance(
                statement.target, ast.Name
            ):
                continue
            if _python_annotation_has_classvar(statement.annotation) or not _python_field_init(
                statement.value
            ):
                continue
            if (
                generated
                and statement.target.id in {"command", "args"}
                and _python_vector_annotation_shape(statement.annotation)
            ):
                positions[statement.target.id] = position
            if generated:
                position += 1
        layouts[node.name] = _PythonVectorClassLayout(generated, positions)
    return layouts


def _python_is_dataclass(node: ast.ClassDef) -> bool:
    for decorator in node.decorator_list:
        expression = decorator.func if isinstance(decorator, ast.Call) else decorator
        if _python_call_name(expression).rsplit(".", 1)[-1] == "dataclass":
            return True
    return False


def _python_annotation_has_classvar(annotation: ast.expr) -> bool:
    return any(
        (isinstance(node, ast.Name) and node.id == "ClassVar")
        or (isinstance(node, ast.Attribute) and node.attr == "ClassVar")
        for node in ast.walk(annotation)
    )


def _python_vector_annotation_shape(annotation: ast.expr) -> bool:
    vector_names = {"list", "List", "Sequence", "tuple", "Tuple", "str", "Iterable", "Any"}
    return any(
        (isinstance(node, ast.Name) and node.id in vector_names)
        or (isinstance(node, ast.Attribute) and node.attr in vector_names)
        for node in ast.walk(annotation)
    )


def _python_field_init(value: ast.expr | None) -> bool:
    if not isinstance(value, ast.Call):
        return True
    if _python_call_name(value.func).rsplit(".", 1)[-1] != "field":
        return True
    return not any(
        keyword.arg == "init"
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value is False
        for keyword in value.keywords
    )


def _python_call_name(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        prefix = _python_call_name(func.value)
        return f"{prefix}.{func.attr}" if prefix else func.attr
    return ""


def _python_json_patch_vector_hits(
    source: str,
    tree: ast.Module,
    scopes: list[_ScopeRange],
    relative: str,
) -> list[LexicalHit]:
    hits: list[LexicalHit] = []
    lines = source.splitlines()
    module_assignments = _python_named_assignments(tree)
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    local_cache: dict[int, dict[str, list[ast.expr]]] = {}

    def owning_function(node: ast.AST) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
        current = node
        while current in parents:
            current = parents[current]
            if isinstance(current, ast.FunctionDef | ast.AsyncFunctionDef):
                return current
        return None

    def local_assignments_for(
        function: ast.FunctionDef | ast.AsyncFunctionDef | None,
    ) -> dict[str, list[ast.expr]]:
        if function is None:
            return {}
        key = id(function)
        if key not in local_cache:
            local_cache[key] = _python_local_named_assignments(function)
        return local_cache[key]

    def add_hit(expression: ast.expr) -> None:
        line_number = expression.lineno
        hits.append(
            LexicalHit(
                file=relative,
                line=line_number,
                family="python-json-patch-vector",
                scope=_scope_for_line(scopes, line_number),
                text=lines[line_number - 1].strip(),
            )
        )

    def vector_path_expression(
        expression: ast.expr, local_assignments: dict[str, list[ast.expr]]
    ) -> bool:
        patch_path = _python_resolved_kind(expression, local_assignments, module_assignments)
        return patch_path is not None and _python_json_patch_vector_path(patch_path)

    for node in ast.walk(tree):
        if isinstance(node, ast.Dict | ast.Call) and not _python_update_payload(node, parents):
            function = owning_function(node)
            local_assignments = local_assignments_for(function)
            entries = _python_resolved_mapping_entries(node, local_assignments, module_assignments)
            path_expression = entries.get("path")
            if "op" in entries and path_expression is not None:
                if vector_path_expression(path_expression, local_assignments):
                    add_hit(path_expression)

        if isinstance(node, ast.Assign | ast.AnnAssign | ast.AugAssign):
            if node.value is None:
                continue
            function = owning_function(node)
            local_assignments = local_assignments_for(function)
            targets = list(node.targets) if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                for mutation_target in _python_iter_mutation_targets(target):
                    key = _python_probe_target_key(
                        mutation_target, local_assignments, module_assignments
                    )
                    if key == "path" and vector_path_expression(node.value, local_assignments):
                        add_hit(node.value)

        if isinstance(node, ast.Call) and _python_is_mutation_form_call(node):
            function = owning_function(node)
            local_assignments = local_assignments_for(function)
            for key, value in _python_resolved_mutation_call_items(
                node, local_assignments, module_assignments
            ):
                if key == "path" and vector_path_expression(value, local_assignments):
                    add_hit(value)
    return hits


def _python_json_patch_vector_path(path: str) -> bool:
    if not path.startswith("/"):
        return False
    tokens = [token.replace("~1", "/").replace("~0", "~") for token in path.split("/")[1:]]
    container_scope = {"containers", "initContainers", "ephemeralContainers"}
    return any(
        token in {"command", "args"} and any(scope in container_scope for scope in tokens[:index])
        for index, token in enumerate(tokens)
    )


def _python_probe_shape_hits(
    source: str,
    tree: ast.Module,
    scopes: list[_ScopeRange],
    relative: str,
    existing_hits: list[LexicalHit],
) -> list[LexicalHit]:
    hits: list[LexicalHit] = []
    lines = source.splitlines()
    module_assignments = _python_named_assignments(tree)
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    local_cache: dict[int, dict[str, list[ast.expr]]] = {}
    initially_seen = {(hit.line, hit.family, hit.scope, hit.text) for hit in existing_hits}

    def owning_function(node: ast.AST) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
        current = node
        while current in parents:
            current = parents[current]
            if isinstance(current, ast.FunctionDef | ast.AsyncFunctionDef):
                return current
        return None

    def local_assignments_for(
        function: ast.FunctionDef | ast.AsyncFunctionDef | None,
    ) -> dict[str, list[ast.expr]]:
        if function is None:
            return {}
        key = id(function)
        if key not in local_cache:
            local_cache[key] = _python_local_named_assignments(function)
        return local_cache[key]

    def add_hit(expression: ast.expr, shape: str) -> None:
        line_number = expression.lineno
        family = (
            "python-command-probe-literal" if shape == "command" else "python-typed-probe-reference"
        )
        scope = _scope_for_line(scopes, line_number)
        text = lines[line_number - 1].strip()
        if (line_number, family, scope, text) in initially_seen:
            return
        hits.append(
            LexicalHit(
                file=relative,
                line=line_number,
                family=family,
                scope=scope,
                text=text,
            )
        )

    for node in ast.walk(tree):
        if isinstance(node, ast.Dict | ast.Call) and not _python_update_payload(node, parents):
            function = owning_function(node)
            local_assignments = local_assignments_for(function)
            entries = _python_resolved_mapping_entries(node, local_assignments, module_assignments)
            mutation_payload = _python_probe_node_receives_payload(
                node,
                parents,
                function,
                tree,
                local_assignments,
                module_assignments,
            )
            shape = _python_probe_shape(
                entries,
                local_assignments,
                module_assignments,
                mutation_payload=mutation_payload,
            )
            type_expression = entries.get("type")
            if shape is not None and type_expression is not None:
                add_hit(type_expression, shape)

        if isinstance(node, ast.Assign | ast.AnnAssign | ast.AugAssign):
            if node.value is None:
                continue
            function = owning_function(node)
            local_assignments = local_assignments_for(function)
            targets = list(node.targets) if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                for mutation_target in _python_iter_mutation_targets(target):
                    key = _python_probe_target_key(
                        mutation_target, local_assignments, module_assignments
                    )
                    if key != "type" or not isinstance(
                        mutation_target, ast.Subscript | ast.Attribute
                    ):
                        continue
                    shape = _python_probe_mutation_shape(
                        node.value,
                        mutation_target.value,
                        local_assignments,
                        module_assignments,
                        scope_node=function if function is not None else tree,
                    )
                    if shape is not None:
                        add_hit(node.value, shape)

        if isinstance(node, ast.Call) and _python_is_mutation_form_call(node):
            function = owning_function(node)
            local_assignments = local_assignments_for(function)
            object_expression = _python_mutation_call_object(node)
            for key, value in _python_resolved_mutation_call_items(
                node, local_assignments, module_assignments
            ):
                if key != "type":
                    continue
                shape = _python_probe_mutation_shape(
                    value,
                    object_expression,
                    local_assignments,
                    module_assignments,
                    scope_node=function if function is not None else tree,
                )
                if shape is not None:
                    add_hit(value, shape)
    return hits


def _python_update_payload(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> bool:
    parent = parents.get(node)
    return (
        isinstance(node, ast.Dict)
        and isinstance(parent, ast.Call)
        and node in parent.args
        and isinstance(parent.func, ast.Attribute)
        and parent.func.attr == "update"
    )


def _python_probe_shape(
    entries: dict[str, ast.expr],
    local_assignments: dict[str, list[ast.expr]],
    module_assignments: dict[str, list[ast.expr]],
    *,
    mutation_payload: bool = False,
) -> str | None:
    type_expression = entries.get("type")
    if type_expression is None:
        return None
    probe_type = _python_resolved_kind(type_expression, local_assignments, module_assignments)
    has_probe_payload = mutation_payload or any(
        key != "type" and key in _LEXICAL_PROBE_PAYLOAD_KEYS for key in entries
    )
    if probe_type == "command":
        return "command"
    if probe_type in _LEXICAL_PROBE_TYPES or (probe_type is not None and has_probe_payload):
        return "typed"
    if probe_type is None and has_probe_payload:
        return "unresolved"
    return None


def _python_probe_mutation_shape(
    value: ast.expr,
    object_expression: ast.expr | None,
    local_assignments: dict[str, list[ast.expr]],
    module_assignments: dict[str, list[ast.expr]],
    *,
    scope_node: ast.AST,
) -> str | None:
    probe_type = _python_resolved_kind(value, local_assignments, module_assignments)
    if probe_type == "command":
        return "command"
    if probe_type in _LEXICAL_PROBE_TYPES:
        return "typed"
    plausible = _python_probe_object_plausible(
        object_expression,
        local_assignments,
        module_assignments,
        scope_node=scope_node,
    )
    if probe_type is not None and plausible:
        return "typed"
    if probe_type is None and plausible:
        return "unresolved"
    return None


def _python_probe_object_plausible(
    object_expression: ast.expr | None,
    local_assignments: dict[str, list[ast.expr]],
    module_assignments: dict[str, list[ast.expr]],
    *,
    scope_node: ast.AST,
) -> bool:
    if not isinstance(object_expression, ast.Name):
        return False
    candidates = [
        *local_assignments.get(object_expression.id, []),
        *module_assignments.get(object_expression.id, []),
    ]
    if candidates and isinstance(candidates[0], ast.Dict | ast.Call):
        entries = _python_resolved_mapping_entries(
            candidates[0], local_assignments, module_assignments
        )
        if any(key in _LEXICAL_PROBE_PAYLOAD_KEYS for key in entries):
            return True
    return _python_probe_name_has_payload_mutation(
        object_expression.id, scope_node, local_assignments, module_assignments
    )


def _python_probe_node_receives_payload(
    node: ast.Dict | ast.Call,
    parents: dict[ast.AST, ast.AST],
    function: ast.FunctionDef | ast.AsyncFunctionDef | None,
    tree: ast.Module,
    local_assignments: dict[str, list[ast.expr]],
    module_assignments: dict[str, list[ast.expr]],
) -> bool:
    parent = parents.get(node)
    targets: list[ast.expr] = []
    if isinstance(parent, ast.Assign) and parent.value is node:
        targets = list(parent.targets)
    elif isinstance(parent, ast.AnnAssign) and parent.value is node:
        targets = [parent.target]
    scope_node: ast.AST = function if function is not None else tree
    return any(
        isinstance(target, ast.Name)
        and _python_probe_name_has_payload_mutation(
            target.id, scope_node, local_assignments, module_assignments
        )
        for target in targets
    )


def _python_probe_name_has_payload_mutation(
    name: str,
    scope_node: ast.AST,
    local_assignments: dict[str, list[ast.expr]],
    module_assignments: dict[str, list[ast.expr]],
) -> bool:
    for node in ast.walk(scope_node):
        if isinstance(node, ast.Assign | ast.AnnAssign | ast.AugAssign):
            targets = list(node.targets) if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                for mutation_target in _python_iter_mutation_targets(target):
                    if not (
                        isinstance(mutation_target, ast.Subscript | ast.Attribute)
                        and isinstance(mutation_target.value, ast.Name)
                        and mutation_target.value.id == name
                    ):
                        continue
                    key = _python_probe_target_key(
                        mutation_target, local_assignments, module_assignments
                    )
                    if key in _LEXICAL_PROBE_PAYLOAD_KEYS:
                        return True
        elif isinstance(node, ast.Call) and _python_is_mutation_form_call(node):
            object_expression = _python_mutation_call_object(node)
            if not isinstance(object_expression, ast.Name) or object_expression.id != name:
                continue
            for key, _value in _python_resolved_mutation_call_items(
                node, local_assignments, module_assignments
            ):
                if key in _LEXICAL_PROBE_PAYLOAD_KEYS:
                    return True
    return False


def _python_probe_target_key(
    target: ast.expr,
    local_assignments: dict[str, list[ast.expr]],
    module_assignments: dict[str, list[ast.expr]],
) -> str | None:
    key = _python_mutation_key(target)
    if key is None and isinstance(target, ast.Subscript):
        key = _python_resolved_kind(target.slice, local_assignments, module_assignments)
    return key


def _python_mutation_call_object(node: ast.Call) -> ast.expr | None:
    if isinstance(node.func, ast.Attribute):
        return node.func.value
    if isinstance(node.func, ast.Name) and node.func.id == "setattr" and node.args:
        return node.args[0]
    return None


def _python_mapping_entries(node: ast.Dict | ast.Call) -> dict[str, ast.expr]:
    if isinstance(node, ast.Dict):
        return {
            key.value: value
            for key, value in zip(node.keys, node.values, strict=False)
            if isinstance(key, ast.Constant) and isinstance(key.value, str)
        }
    terminal = _python_call_name(node.func).rsplit(".", 1)[-1]
    if terminal == "dict" or terminal.startswith("V1"):
        return {keyword.arg: keyword.value for keyword in node.keywords if keyword.arg is not None}
    return {}


def _python_resolved_mapping_entries(
    node: ast.Dict | ast.Call,
    local_assignments: dict[str, list[ast.expr]],
    module_assignments: dict[str, list[ast.expr]],
) -> dict[str, ast.expr]:
    entries = _python_mapping_entries(node)
    if isinstance(node, ast.Dict):
        for key_node, value in zip(node.keys, node.values, strict=False):
            if key_node is None or (
                isinstance(key_node, ast.Constant) and isinstance(key_node.value, str)
            ):
                continue
            key = _python_resolved_kind(key_node, local_assignments, module_assignments)
            if key is not None and key not in entries:
                entries[key] = value
    return entries


def _python_iter_scope_nodes(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> Iterable[ast.AST]:
    def visit(node: ast.AST) -> Iterable[ast.AST]:
        for child in ast.iter_child_nodes(node):
            if isinstance(
                child, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Lambda
            ):
                continue
            yield child
            yield from visit(child)

    yield from visit(function)


def _python_assignment_nodes(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> Iterable[tuple[ast.stmt, list[ast.expr], ast.expr]]:
    for node in _python_iter_scope_nodes(function):
        if isinstance(node, ast.Assign):
            yield node, list(node.targets), node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            yield node, [node.target], node.value
        elif isinstance(node, ast.AugAssign):
            yield node, [node.target], node.value


def _python_record_assignments(
    assignments: dict[str, list[ast.expr]],
    targets: list[ast.expr],
    value: ast.expr,
) -> None:
    for target in targets:
        if isinstance(target, ast.Name):
            assignments.setdefault(target.id, []).append(value)


def _python_named_assignments(tree: ast.Module) -> dict[str, list[ast.expr]]:
    assignments: dict[str, list[ast.expr]] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            _python_record_assignments(assignments, list(node.targets), node.value)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            _python_record_assignments(assignments, [node.target], node.value)
    return assignments


def _python_local_named_assignments(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> dict[str, list[ast.expr]]:
    assignments: dict[str, list[ast.expr]] = {}
    for _, targets, value in _python_assignment_nodes(function):
        _python_record_assignments(assignments, targets, value)
    return assignments


def _python_static_string(expression: ast.expr) -> str | None:
    if isinstance(expression, ast.Constant):
        return expression.value if isinstance(expression.value, str) else None
    if isinstance(expression, ast.JoinedStr):
        parts: list[str] = []
        for value in expression.values:
            if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
                return None
            parts.append(value.value)
        return "".join(parts) if parts else None
    if isinstance(expression, ast.BinOp) and isinstance(expression.op, ast.Add):
        left = _python_static_string(expression.left)
        right = _python_static_string(expression.right)
        if left is not None and right is not None:
            return left + right
    return None


def _python_mutation_key(target: ast.expr) -> str | None:
    if isinstance(target, ast.Subscript):
        key = target.slice
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            return key.value
    if isinstance(target, ast.Attribute):
        return target.attr
    return None


def _python_iter_mutation_targets(target: ast.expr) -> Iterable[ast.expr]:
    if isinstance(target, ast.Subscript | ast.Attribute):
        yield target
    elif isinstance(target, ast.Tuple | ast.List):
        for child in target.elts:
            yield from _python_iter_mutation_targets(child)
    elif isinstance(target, ast.Starred):
        yield from _python_iter_mutation_targets(target.value)


def _python_resolved_vector_target_key(
    target: ast.expr,
    local_assignments: dict[str, list[ast.expr]],
    module_assignments: dict[str, list[ast.expr]],
) -> str | None:
    key = _python_mutation_key(target)
    if key is None and isinstance(target, ast.Subscript):
        key = _python_resolved_kind(target.slice, local_assignments, module_assignments)
    if key in {"command", "args"}:
        return key
    if isinstance(target, ast.Subscript):
        return _python_resolved_vector_target_key(
            target.value, local_assignments, module_assignments
        )
    return None


def _python_vector_method_call_item(
    node: ast.Call,
    local_assignments: dict[str, list[ast.expr]],
    module_assignments: dict[str, list[ast.expr]],
) -> ast.expr | None:
    if not isinstance(node.func, ast.Attribute) or node.func.attr not in {
        "append",
        "extend",
        "insert",
    }:
        return None
    key = _python_mutation_key(node.func.value)
    if key is None and isinstance(node.func.value, ast.Subscript):
        key = _python_resolved_kind(node.func.value.slice, local_assignments, module_assignments)
    if key not in {"command", "args"}:
        return None
    argument_index = 1 if node.func.attr == "insert" else 0
    if len(node.args) <= argument_index:
        return None
    return node.args[argument_index]


def _python_is_mutation_form_call(node: ast.Call) -> bool:
    if isinstance(node.func, ast.Attribute):
        return node.func.attr in {"update", "setdefault", "__setitem__", "__setattr__"}
    return isinstance(node.func, ast.Name) and node.func.id == "setattr"


def _python_literal_update_dict_item(node: ast.Call, value: ast.expr) -> bool:
    if not isinstance(node.func, ast.Attribute) or node.func.attr != "update" or not node.args:
        return False
    first = node.args[0]
    if not isinstance(first, ast.Dict):
        return False
    return any(
        candidate is value for _key_node, candidate in zip(first.keys, first.values, strict=False)
    )


def _python_resolved_mutation_call_items(
    node: ast.AST,
    local_assignments: dict[str, list[ast.expr]],
    module_assignments: dict[str, list[ast.expr]],
) -> Iterable[tuple[str, ast.expr]]:
    if not isinstance(node, ast.Call):
        return
    if isinstance(node.func, ast.Attribute) and node.func.attr == "update":
        if node.args:
            first = node.args[0]
            if isinstance(first, ast.Dict):
                for key_node, value in zip(first.keys, first.values, strict=True):
                    if key_node is not None:
                        key = _python_resolved_kind(key_node, local_assignments, module_assignments)
                        if key is not None:
                            yield key, value
            elif isinstance(first, ast.List | ast.Tuple):
                for item in first.elts:
                    if isinstance(item, ast.Tuple) and len(item.elts) == 2:
                        key = _python_resolved_kind(
                            item.elts[0], local_assignments, module_assignments
                        )
                        if key is not None:
                            yield key, item.elts[1]
        for keyword in node.keywords:
            if keyword.arg is not None:
                yield keyword.arg, keyword.value
    elif isinstance(node.func, ast.Attribute) and node.func.attr in {
        "setdefault",
        "__setitem__",
        "__setattr__",
    }:
        if len(node.args) > 1:
            key = _python_resolved_kind(node.args[0], local_assignments, module_assignments)
            if key is not None:
                yield key, node.args[1]
    elif isinstance(node.func, ast.Name) and node.func.id == "setattr":
        if len(node.args) > 2:
            key = _python_resolved_kind(node.args[1], local_assignments, module_assignments)
            if key is not None:
                yield key, node.args[2]


def _python_resolved_kind(
    expression: ast.expr,
    local_assignments: dict[str, list[ast.expr]],
    module_assignments: dict[str, list[ast.expr]],
) -> str | None:
    value = _python_static_string(expression)
    if value is not None:
        return value
    if not isinstance(expression, ast.Name):
        return None
    for target in [
        *local_assignments.get(expression.id, []),
        *module_assignments.get(expression.id, []),
    ]:
        resolved = _python_static_string(target)
        if resolved is not None:
            return resolved
    return None


def _python_constructor_state(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    module_assignments: dict[str, list[ast.expr]],
) -> str:
    local_assignments = _python_local_named_assignments(function)
    unknown_kind = False
    has_pod = False
    has_workload = False
    has_structure = False

    def record_kind(expression: ast.expr) -> None:
        nonlocal unknown_kind, has_pod, has_workload
        value = _python_resolved_kind(expression, local_assignments, module_assignments)
        if value is None:
            unknown_kind = True
        elif value == "Pod":
            has_pod = True
        elif value in _LEXICAL_WORKLOAD_KINDS:
            has_workload = True

    for node in _python_iter_scope_nodes(function):
        if isinstance(node, ast.Call):
            terminal = _python_call_name(node.func).rsplit(".", 1)[-1]
            model_kind = _LEXICAL_WORKLOAD_MODEL_KINDS.get(terminal)
            if model_kind == "Pod":
                has_pod = True
            elif model_kind in _LEXICAL_WORKLOAD_KINDS:
                has_workload = True
            elif terminal in _LEXICAL_WORKLOAD_STRUCTURE_MODELS:
                has_structure = True
            for mutation_key, mutation_value in _python_resolved_mutation_call_items(
                node, local_assignments, module_assignments
            ):
                if mutation_key == "kind":
                    record_kind(mutation_value)
                elif mutation_key in _LEXICAL_CONSTRUCTOR_STRUCTURE_KEYS:
                    has_structure = True
        if isinstance(node, ast.Dict | ast.Call):
            entries = _python_mapping_entries(node)
            if (
                isinstance(node, ast.Call)
                and not entries
                and not _python_is_mutation_form_call(node)
            ):
                entries = {
                    keyword.arg: keyword.value
                    for keyword in node.keywords
                    if keyword.arg is not None
                }
            if "kind" in entries:
                record_kind(entries["kind"])
            if any(key in _LEXICAL_CONSTRUCTOR_STRUCTURE_KEYS for key in entries):
                has_structure = True
    for _, targets, value in _python_assignment_nodes(function):
        for target in targets:
            key = _python_mutation_key(target)
            if key is None and isinstance(target, ast.Subscript):
                key = _python_resolved_kind(target.slice, local_assignments, module_assignments)
            if key == "kind":
                record_kind(value)
            elif key in _LEXICAL_CONSTRUCTOR_STRUCTURE_KEYS:
                has_structure = True
    if has_pod:
        return "pod"
    if has_workload:
        return "workload"
    if unknown_kind or has_structure:
        return "unknown"
    return "none"


def _python_possibly_executable_vector(expression: ast.expr) -> bool:
    if isinstance(expression, ast.Constant):
        return isinstance(expression.value, str) and bool(expression.value.strip())
    if isinstance(expression, ast.List | ast.Tuple):
        return bool(expression.elts)
    if isinstance(expression, ast.JoinedStr):
        return bool(expression.values)
    return True


def _python_indirect_vector_expression(expression: ast.expr) -> bool:
    return isinstance(
        expression,
        ast.Name
        | ast.Attribute
        | ast.Call
        | ast.Subscript
        | ast.IfExp
        | ast.NamedExpr
        | ast.BoolOp
        | ast.BinOp,
    )


def sweep_yaml_source(source: str, relative: str) -> list[LexicalHit]:
    """Sweep one YAML file for raw executable payload spellings."""
    hits: list[LexicalHit] = []
    if relative.startswith("deploy/helm/"):
        for line_number, line in enumerate(source.splitlines(), start=1):
            if re.match(r"^\s*command\s*:", line):
                hits.append(
                    LexicalHit(
                        file=relative,
                        line=line_number,
                        family="yaml-deployment-template-argv",
                        scope="<yaml>",
                        text=line.strip(),
                    )
                )
        return hits
    for line_number, line in enumerate(source.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        family: str | None = None
        if _YAML_PATCH_VECTOR_RE.search(line):
            family = "yaml-json-patch-vector"
        elif _YAML_PAYLOAD_RE.search(line):
            family = "yaml-probe-payload-key"
        elif _YAML_VECTOR_RE.search(line):
            family = "yaml-workload-vector-key"
        if family is not None:
            hits.append(
                LexicalHit(
                    file=relative,
                    line=line_number,
                    family=family,
                    scope="<yaml>",
                    text=stripped,
                )
            )
    hits.extend(_configmap_script_hits(source, relative))
    return hits


def _configmap_script_hits(source: str, relative: str) -> list[LexicalHit]:
    """Find shell-shaped ConfigMap data without using scanner enumeration code."""
    try:
        documents = list(yaml.safe_load_all(source))
    except yaml.YAMLError:
        return []
    hits: list[LexicalHit] = []
    used_lines: set[int] = set()
    source_lines = source.splitlines()

    def key_line(key: str) -> tuple[int, str]:
        pattern = re.compile(rf"^\s*{re.escape(key)}\s*:\s*")
        for line_number, line in enumerate(source_lines, start=1):
            if line_number not in used_lines and pattern.search(line):
                used_lines.add(line_number)
                return line_number, line.strip()
        return 1, key

    def walk(value: object) -> None:
        if isinstance(value, dict):
            if value.get("kind") == "ConfigMap":
                for section in ("data", "stringData"):
                    entries = value.get(section)
                    if not isinstance(entries, dict):
                        continue
                    for key, text in entries.items():
                        key_text = str(key)
                        if key_text in {"run", "script"}:
                            continue
                        if (
                            not isinstance(text, str)
                            or not text.strip()
                            or not (
                                key_text.endswith((".sh", ".bash")) or _lexical_shell_data(text)
                            )
                        ):
                            continue
                        line_number, line_text = key_line(key_text)
                        hits.append(
                            LexicalHit(
                                file=relative,
                                line=line_number,
                                family="yaml-configmap-script",
                                scope="<yaml>",
                                text=line_text,
                            )
                        )
            for child in value.values():
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    for document in documents:
        walk(document)
    return hits


def _lexical_shell_data(text: str) -> bool:
    """Recognize shell-shaped text without a fixed command vocabulary."""
    stripped = text.strip()
    if not stripped:
        return False
    if stripped.startswith("#!"):
        return True
    bare_commands = 0
    for raw_line in stripped.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if _LEXICAL_SHELL_CONTROL_RE.search(line):
            return True
        match = _LEXICAL_SHELL_INVOCATION_RE.match(line)
        if match is None:
            continue
        command = match.group(1)
        remainder = line[match.end(1) :].strip()
        if remainder or "/" in command or command.startswith("."):
            return True
        bare_commands += 1
    return bare_commands > 0


def lexical_agreement_problems(
    hits: Iterable[LexicalHit],
    rows: Iterable[ScannerRowLike],
    adjudications_path: Path,
) -> list[str]:
    """Return hits with neither a scanner-row match nor an exact false-positive entry."""
    hit_list = list(hits)
    adjudications = _load_adjudications(adjudications_path)
    hit_keys = {hit.adjudication_key() for hit in hit_list}
    problems = [
        f"STALE lexical adjudication: {key[0]}:{key[1]} {key[2]}"
        for key in sorted(adjudications)
        if key not in hit_keys
    ]
    unadjudicated = [hit for hit in hit_list if hit.adjudication_key() not in adjudications]
    row_list = list(rows)

    for key in sorted(adjudications & hit_keys):
        hit = next(hit for hit in hit_list if hit.adjudication_key() == key)
        if _hit_has_row_match(hit, row_list):
            problems.append(f"UNNECESSARY lexical adjudication: {hit.file}:{hit.line} {hit.family}")

    unmatched = _unmatched_hits(unadjudicated, row_list)
    problems.extend(
        f"UNMATCHED lexical hit: {hit.file}:{hit.line} {hit.family} in {hit.scope}: {hit.text}"
        for hit in unmatched
    )
    return problems


def _unmatched_hits(hits: list[LexicalHit], rows: list[ScannerRowLike]) -> list[LexicalHit]:
    matched: set[LexicalHit] = set()
    for hit in hits:
        if hit.family == "python-shell-literal" and _compatible_rows(hit, rows):
            matched.add(hit)

    groups: dict[tuple[str, str, str], list[LexicalHit]] = defaultdict(list)
    for hit in hits:
        if hit.family == "python-shell-literal":
            continue
        scope = "<file>" if hit.family == "python-kubectl-literal" else hit.scope
        groups[(hit.file, scope, hit.family)].append(hit)

    for (file, scope, family), group_hits in groups.items():
        compatible = sorted(
            (
                row
                for row in rows
                if _row_file(row) == file and _group_row_matches(row, scope, family)
            ),
            key=lambda row: row.stable_identity,
        )
        for index, hit in enumerate(sorted(group_hits, key=lambda item: item.line)):
            if index < len(compatible):
                matched.add(hit)
    return [hit for hit in hits if hit not in matched]


def _group_row_matches(row: ScannerRowLike, scope: str, family: str) -> bool:
    if family.startswith("yaml-"):
        return _yaml_row_matches_family(row, family)
    if family == "python-kubectl-literal":
        return row.executable_kind == "kubectl-call"
    return _row_qualname(row) == scope and _python_row_matches_family(row, family)


def _hit_has_row_match(hit: LexicalHit, rows: list[ScannerRowLike]) -> bool:
    return bool(_compatible_rows(hit, rows))


def _compatible_rows(hit: LexicalHit, rows: list[ScannerRowLike]) -> list[ScannerRowLike]:
    if hit.family == "python-shell-literal":
        return [
            row
            for row in rows
            if _row_file(row) == hit.file
            and _row_qualname(row) == hit.scope
            and row.executable_kind
            in {
                "shell-prelude",
                "script-generator",
                "dynamic-executable-path",
                "command-probe",
                "remote-pod-exec",
            }
        ]
    if hit.family == "python-kubectl-literal":
        return [
            row
            for row in rows
            if _row_file(row) == hit.file and row.executable_kind == "kubectl-call"
        ]
    if hit.file.endswith(".py"):
        return [
            row
            for row in rows
            if _row_file(row) == hit.file
            and _row_qualname(row) == hit.scope
            and _python_row_matches_family(row, hit.family)
        ]
    return [
        row
        for row in rows
        if _row_file(row) == hit.file and _yaml_row_matches_family(row, hit.family)
    ]


def _python_row_matches_family(row: ScannerRowLike, family: str) -> bool:
    identity = row.stable_identity
    detail = row.detail
    if family == "python-subprocess-call":
        return row.executable_kind == "local-subprocess" and (
            "subprocess" in identity or "subprocess" in detail
        )
    if family == "python-pod-exec-call":
        return "#call/remote-pod-exec/" in identity
    if family == "python-run-command-call":
        return "#call/kubectl-call/" in identity or "#call/local-subprocess/command" in identity
    if family == "python-build-script-call":
        return row.executable_kind == "dynamic-executable-path" and detail.startswith(
            "script construction"
        )
    if family == "python-create-pod-call":
        return row.executable_kind in {"probe-pod-create", "server-side-dry-run"} and (
            "pod creation" in detail
        )
    if family == "python-guard-create-call":
        return row.executable_kind == "probe-pod-create" and detail.startswith("writer-based")
    if family == "python-fixed-command-vector":
        return row.executable_kind == "embedded-workload-command" or (
            row.executable_kind == "unresolved-execution-surface" and "vector" in row.detail
        )
    if family == "python-workload-vector-reference":
        return row.executable_kind == "embedded-workload-command" or (
            row.executable_kind == "unresolved-execution-surface" and "vector" in row.detail
        )
    if family == "python-command-probe-literal":
        return row.executable_kind == "command-probe"
    if family == "python-typed-probe-reference":
        return row.executable_kind == "typed-probe-shell-fragment" or (
            row.executable_kind == "unresolved-execution-surface" and "probe" in row.detail
        )
    if family == "python-json-patch-apply":
        return detail.startswith("dynamic JSON Patch application")
    if family == "python-json-patch-vector":
        return (
            row.executable_kind == "embedded-workload-command"
            and "json-patch" in row.stable_identity
        )
    if family == "python-generated-exploit-validation":
        return detail.startswith("generated exploit-patch YAML")
    if family == "python-generated-exploit-application":
        return detail.startswith("file-driven exploit-patch")
    return False


def _yaml_row_matches_family(row: ScannerRowLike, family: str) -> bool:
    if family == "yaml-probe-payload-key":
        return row.executable_kind in {"command-probe", "embedded-shell-fragment"}
    if family == "yaml-workload-vector-key":
        return row.executable_kind == "embedded-workload-command"
    if family == "yaml-json-patch-vector":
        return row.executable_kind == "embedded-workload-command" and "json-patch" in (
            row.stable_identity + row.detail
        )
    if family == "yaml-configmap-script":
        return row.executable_kind == "embedded-shell-fragment" and "configmap" in (
            row.stable_identity + row.detail
        )
    if family == "yaml-deployment-template-argv":
        return row.executable_kind == "deployment-template-argv"
    return False


def _row_file(row: ScannerRowLike) -> str:
    if ".py:" in row.locator:
        return row.locator.split(":", 1)[0]
    return row.locator.split("#", 1)[0]


def _row_qualname(row: ScannerRowLike) -> str:
    if ".py:" not in row.locator or "::" not in row.locator:
        return ""
    return row.locator.rsplit("::", 1)[1]


def _load_adjudications(path: Path) -> set[tuple[str, int, str, str]]:
    if not path.exists():
        return set()
    document = json.loads(path.read_text(encoding="utf-8"))
    entries = document.get("false_positives", [])
    adjudications: set[tuple[str, int, str, str]] = set()
    for entry in entries:
        line_text = str(entry["text"])
        digest = hashlib.sha256(line_text.encode("utf-8")).hexdigest()
        adjudications.add((str(entry["file"]), int(entry["line"]), str(entry["family"]), digest))
    return adjudications


def _python_scope_ranges(tree: ast.Module) -> list[_ScopeRange]:
    ranges: list[_ScopeRange] = []

    def visit(node: ast.AST, prefix: list[str]) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
                qualname = ".".join([*prefix, child.name])
                end = child.end_lineno or child.lineno
                ranges.append(_ScopeRange(child.lineno, end, qualname))
                visit(child, [*prefix, child.name])
            else:
                visit(child, prefix)

    visit(tree, [])
    return ranges


def _scope_for_line(ranges: list[_ScopeRange], line_number: int) -> str:
    containing = [item for item in ranges if item.start <= line_number <= item.end]
    if not containing:
        return "<module>"
    return min(containing, key=lambda item: item.end - item.start).qualname


def _python_string_lines(tree: ast.Module) -> set[int]:
    lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            end = node.end_lineno or node.lineno
            lines.update(range(node.lineno, end + 1))
    return lines
