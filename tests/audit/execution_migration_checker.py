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

"""Mechanical exploit-execution-path scanner and migration-matrix checker.

The scanner reads Python source and YAML configuration as data. It never
imports product modules and never executes probe text. Python findings are
logical execution paths: shell construction, shell transport, subprocess use,
validation probes, and probe-pod creation. YAML findings are declared probe,
API-operation, embedded shell, and embedded workload-command entries.
"""

import ast
import hashlib
import json
import re
import shlex
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

MIGRATION_TARGETS = frozenset(
    {
        "api-observation",
        "server-side-dry-run",
        "purpose-built-probe",
        "approved-container-context-probe",
        "removal",
    }
)

EXECUTABLE_KINDS = frozenset(
    {
        "typed-probe-shell-fragment",
        "command-probe",
        "embedded-shell-fragment",
        "embedded-workload-command",
        "kubernetes-api-operation",
        "script-generator",
        "shell-prelude",
        "dynamic-executable-path",
        "remote-pod-exec",
        "kubectl-call",
        "local-subprocess",
        "server-side-dry-run",
        "probe-pod-create",
        "probe-pod-manifest",
        "workload-constructor",
        "unresolved-execution-surface",
        "deployment-template-argv",
        "validation-path",
    }
)

REQUIRED_ROW_STRING_FIELDS = frozenset(
    {
        "security_claim",
        "output_parsing",
        "cleanup_behavior",
        "failure_ambiguity",
        "rationale",
    }
)
REQUIRED_ROW_LIST_FIELDS = frozenset({"inputs", "privileges", "side_effects"})
_HEX_64 = re.compile(r"^[0-9a-f]{64}$")
_SLUG_UNSAFE = re.compile(r"[^A-Za-z0-9_.-]+")
_SUBPROCESS_FUNCS = frozenset(
    {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}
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
_EXECUTABLE_REFERENCES = frozenset(
    {"exec_in_pod", "run_command", "build_script", "create_guard_infrastructure_object"}
)
_SHELL_TEXT_HINT = re.compile(
    r"(/bin/sh|\bsh\s+-c\b|\bbash\s+-c\b|\bkimera_[a-z0-9_]+|\bDBSIZE\b"
    r"|\bnc\b|\bcurl\b|\bwget\b|\bnslookup\b|\bprintf\b|\becho\b|\bif\s*\[|\$\()"
)
_SHELL_STRUCTURAL_HINT = re.compile(
    r"(&&|\|\||[;|`()]|\$\(|>>?|<<?|\\$|(?<!\S)!\s+\S"
    r"|\b(?:if|then|elif|else|fi|for|while|until|do|done|case|esac|function)\b)"
)
_SHELL_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SHELL_COMMAND_WORD_RE = re.compile(r"^[a-z0-9_+./-]+$")
_WORKLOAD_KINDS = frozenset(
    {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet"}
)
_WORKLOAD_MODEL_KINDS = {
    "V1Pod": "Pod",
    "V1Deployment": "Deployment",
    "V1StatefulSet": "StatefulSet",
    "V1DaemonSet": "DaemonSet",
    "V1Job": "Job",
    "V1CronJob": "CronJob",
    "V1ReplicaSet": "ReplicaSet",
}
_WORKLOAD_STRUCTURE_MODELS = frozenset({"V1Container", "V1EphemeralContainer"})
_CONSTRUCTOR_STRUCTURE_KEYS = frozenset(
    {"spec", "containers", "initContainers", "ephemeralContainers", "template"}
)
_PROBE_TYPES = frozenset(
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
_PROBE_PAYLOAD_KEYS = frozenset(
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


@dataclass(frozen=True)
class ExecutablePath:
    """One mechanically enumerated executable path."""

    stable_identity: str
    executable_kind: str
    locator: str
    fingerprint: str
    detail: str

    def describe(self) -> str:
        """Return a human-readable finding."""
        return f"{self.stable_identity} ({self.executable_kind}; {self.detail})"


@dataclass(frozen=True)
class _VectorResolution:
    """Static resolution result for one command vector expression."""

    resolved: bool
    evidence: tuple[ast.AST, ...]


@dataclass(frozen=True)
class _VectorClassLayout:
    """Generated positional constructor layout for vector fields."""

    constructor_generated: bool
    field_positions: dict[str, int]


def scan_repository(repo_root: Path) -> list[ExecutablePath]:
    """Enumerate every supported execution path in the repository."""
    paths = scan_config_tree(repo_root / "src" / "kimera" / "config", repo_root)
    paths.extend(scan_python_tree(repo_root / "src", "kimera", repo_root))
    paths.extend(scan_helm_chart(repo_root / "deploy" / "helm" / "kimera", repo_root))
    return sorted(paths, key=lambda path: path.stable_identity)


def scan_helm_chart(chart_root: Path, repo_root: Path) -> list[ExecutablePath]:
    """Enumerate embedded argv in Helm workload templates without rendering them."""
    chart_root = chart_root.resolve()
    repo_root = repo_root.resolve()
    template_root = chart_root / "templates"
    if not template_root.is_dir():
        return []
    values: dict[str, Any] = {}
    values_path = chart_root / "values.yaml"
    if values_path.is_file():
        loaded = yaml.safe_load(values_path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            values = loaded
    paths: list[ExecutablePath] = []
    for path in sorted(template_root.glob("*.yaml")):
        relative = path.relative_to(repo_root).as_posix()
        entries = _helm_command_entries(path.read_text(encoding="utf-8"))
        for index, entry in enumerate(entries):
            container_index = entry["container_index"]
            key_path = f"spec.template.spec.containers[{container_index}].command"
            if entry["kind"] not in _WORKLOAD_KINDS:
                key_path = f"template_commands[{index}]"
            value_context: dict[str, Any] = {"mode": values.get("mode")}
            joined_template = "\n".join(entry["args_template"])
            for value_path in sorted(
                set(re.findall(r"\.Values\.([A-Za-z0-9_.-]+)", joined_template))
            ):
                value_context[value_path] = _helm_value_at_path(values, value_path)
            paths.append(
                _config_path(
                    relative,
                    key_path,
                    "deployment-template-argv",
                    f"Helm {entry['kind'] or 'template'} embedded argv",
                    {
                        "kind": entry["kind"],
                        "template_gates": entry["template_gates"],
                        "command": entry["command"],
                        "args_template": entry["args_template"],
                        "values": value_context,
                    },
                    discriminator=f"deployment-template-argv-{index}",
                )
            )
    return paths


def _helm_value_at_path(values: dict[str, Any], value_path: str) -> Any:
    current: Any = values
    for part in value_path.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def _helm_command_entries(text: str) -> list[dict[str, Any]]:
    lines = text.splitlines()
    entries: list[dict[str, Any]] = []
    for index, line in enumerate(lines):
        match = re.match(r"^(\s*)command\s*:\s*(.*?)\s*$", line)
        if match is None:
            continue
        indent = len(match.group(1))
        kind = ""
        for previous in reversed(lines[:index]):
            kind_match = re.match(r"^\s*kind\s*:\s*([^\s#]+)", previous)
            if kind_match is not None:
                kind = kind_match.group(1)
                break
        args_template: list[str] = []
        for candidate_index in range(index + 1, len(lines)):
            candidate = lines[candidate_index]
            candidate_indent = len(candidate) - len(candidate.lstrip())
            if candidate.strip() and candidate_indent < indent:
                break
            args_match = re.match(r"^\s*args\s*:\s*(.*?)\s*$", candidate)
            if args_match is None or candidate_indent != indent:
                continue
            inline_args = args_match.group(1)
            if inline_args:
                args_template.append(inline_args)
            else:
                args_template.extend(_helm_block_lines(lines, candidate_index + 1, indent))
            break
        entries.append(
            {
                "kind": kind,
                "template_gates": _helm_template_gates(lines[:index]),
                "container_index": _helm_container_index(lines, index, indent),
                "command": _helm_yaml_value(match.group(2)),
                "args_template": args_template,
            }
        )
    return entries


def _helm_template_gates(lines: list[str]) -> list[str]:
    return [stripped for line in lines if re.match(r"^\{\{-?\s*if\b", stripped := line.strip())]


def _helm_container_index(lines: list[str], command_index: int, command_indent: int) -> int:
    containers_start = 0
    for index in range(command_index - 1, -1, -1):
        if re.match(r"^\s*containers\s*:", lines[index]):
            containers_start = index + 1
            break
    container_index = -1
    for line in lines[containers_start:command_index]:
        indent = len(line) - len(line.lstrip())
        if indent < command_indent and re.match(r"^\s*-\s+name\s*:", line):
            container_index += 1
    return max(container_index, 0)


def _helm_block_lines(lines: list[str], start: int, parent_indent: int) -> list[str]:
    block: list[str] = []
    for line in lines[start:]:
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        if stripped and indent <= parent_indent:
            break
        if stripped:
            block.append(stripped)
    return block


def _helm_yaml_value(text: str) -> Any:
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError:
        return text


def scan_config_tree(config_root: Path, repo_root: Path) -> list[ExecutablePath]:
    """Enumerate executable entries in technique and exploit YAML."""
    paths: list[ExecutablePath] = []
    for group in ("techniques", "exploits"):
        for path in sorted((config_root / group).glob("*.yaml")):
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            if not isinstance(data, dict):
                continue
            relative = path.relative_to(repo_root).as_posix()
            paths.extend(_scan_config_file(data, relative, group))
    return paths


def scan_python_tree(src_root: Path, package: str, repo_root: Path) -> list[ExecutablePath]:
    """Enumerate executable paths in every Python file under ``src_root/package``."""
    root = src_root / package
    sources: list[tuple[Path, ast.Module]] = []
    vector_class_layouts: dict[str, _VectorClassLayout] = {}
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        sources.append((path, tree))
        vector_class_layouts.update(_class_vector_layouts(tree))
    paths: list[ExecutablePath] = []
    for path, tree in sources:
        relative = path.relative_to(repo_root).as_posix()
        module = ".".join(path.relative_to(src_root).with_suffix("").parts)
        scanner = _PythonScanner(tree, module, relative, vector_class_layouts)
        scanner.visit(tree)
        paths.extend(scanner.paths)
    return paths


def scan_python_source(
    source: str,
    module: str,
    locator_file: str,
    *,
    vector_class_layouts: dict[str, _VectorClassLayout] | None = None,
) -> list[ExecutablePath]:
    """Enumerate executable paths in one Python source string."""
    tree = ast.parse(source)
    scanner = _PythonScanner(tree, module, locator_file, vector_class_layouts)
    scanner.visit(tree)
    return scanner.paths


def load_matrix_rows(path: Path) -> list[Any]:
    """Load rows from a migration matrix JSON document."""
    document = json.loads(path.read_text(encoding="utf-8"))
    rows = document.get("rows", [])
    if not isinstance(rows, list):
        raise TypeError("execution migration matrix rows must be a list")
    return rows


def matrix_problems(paths: Iterable[ExecutablePath], rows: list[Any]) -> list[str]:
    """Return every coverage, staleness, duplicate, and row-shape problem."""
    problems = _validate_rows(rows)
    row_dicts = [row for row in rows if isinstance(row, dict)]
    scanned = list(paths)
    by_identity: dict[str, ExecutablePath] = {}
    for path in scanned:
        if path.stable_identity in by_identity:
            problems.append(f"DUPLICATE enumerated path: {path.stable_identity}")
        by_identity[path.stable_identity] = path

    rows_by_identity: dict[str, dict[str, Any]] = {}
    for row in row_dicts:
        identity = row.get("stable_identity")
        if isinstance(identity, str) and identity not in rows_by_identity:
            rows_by_identity[identity] = row

    for path in scanned:
        matched_row = rows_by_identity.get(path.stable_identity)
        if matched_row is None:
            problems.append(f"UNCLASSIFIED executable path: {path.describe()}")
            continue
        if matched_row.get("definition_sha256") != path.fingerprint:
            problems.append(
                "STALE matrix fingerprint: "
                f"{path.stable_identity} has definition {path.fingerprint}, "
                f"matrix has {matched_row.get('definition_sha256')!r}"
            )
        if matched_row.get("executable_kind") != path.executable_kind:
            problems.append(
                "STALE matrix kind: "
                f"{path.stable_identity} is {path.executable_kind}, "
                f"matrix has {matched_row.get('executable_kind')!r}"
            )
        if not _locator_matches(path, matched_row.get("locator")):
            problems.append(
                f"STALE matrix locator: {path.stable_identity} does not match its row locator"
            )

    for row in row_dicts:
        identity = row.get("stable_identity")
        if isinstance(identity, str) and identity not in by_identity:
            problems.append(f"STALE matrix row: {identity} matches no enumerated path")
    return problems


def _locator_matches(path: ExecutablePath, locator: Any) -> bool:
    """Check that a structured row locator points at the enumerated source."""
    if not isinstance(locator, dict):
        return False
    if path.stable_identity.startswith("config:"):
        expected = f"{locator.get('file')}#{locator.get('key_path')}"
        return (
            bool(locator.get("file"))
            and locator.get("type") == "config"
            and expected == path.locator
        )
    if path.stable_identity.startswith("python:"):
        module_qualname = path.locator.split(":", 1)[1]
        module, separator, qualname = module_qualname.partition("::")
        return (
            locator.get("type") == "python"
            and bool(separator)
            and locator.get("module") == module
            and locator.get("qualname") == qualname
        )
    return False


def _validate_rows(rows: list[Any]) -> list[str]:
    problems: list[str] = []
    seen: set[str] = set()
    required = {
        "stable_identity",
        "executable_kind",
        "security_claim",
        "inputs",
        "privileges",
        "side_effects",
        "output_parsing",
        "cleanup_behavior",
        "failure_ambiguity",
        "migration_target",
        "rationale",
        "definition_sha256",
        "locator",
    }
    for index, row in enumerate(rows):
        label = f"row {index}"
        if not isinstance(row, dict):
            problems.append(f"INVALID matrix row {label}: row must be an object")
            continue
        identity = row.get("stable_identity")
        if isinstance(identity, str) and identity:
            label = identity
            if identity in seen:
                problems.append(f"DUPLICATE matrix row: {identity}")
            seen.add(identity)
        missing = sorted(field for field in required if field not in row)
        if missing:
            problems.append(f"INVALID matrix row {label}: missing {', '.join(missing)}")
            continue
        if not isinstance(row["stable_identity"], str) or not row["stable_identity"]:
            problems.append(f"INVALID matrix row {label}: stable_identity must be non-empty")
        if row["executable_kind"] not in EXECUTABLE_KINDS:
            problems.append(
                f"INVALID matrix row {label}: unknown executable_kind {row['executable_kind']!r}"
            )
        if row["migration_target"] not in MIGRATION_TARGETS:
            problems.append(
                f"INVALID matrix row {label}: unknown migration_target {row['migration_target']!r}"
            )
        if not isinstance(row["definition_sha256"], str) or not _HEX_64.fullmatch(
            row["definition_sha256"]
        ):
            problems.append(
                f"INVALID matrix row {label}: definition_sha256 must be lowercase SHA-256 hex"
            )
        for field in sorted(REQUIRED_ROW_STRING_FIELDS):
            if not isinstance(row[field], str) or not row[field].strip():
                problems.append(f"INVALID matrix row {label}: {field} must be non-empty")
        for field in sorted(REQUIRED_ROW_LIST_FIELDS):
            value = row[field]
            if (
                not isinstance(value, list)
                or not value
                or any(not isinstance(item, str) or not item.strip() for item in value)
            ):
                problems.append(
                    f"INVALID matrix row {label}: {field} must be a non-empty string list"
                )
        if not isinstance(row["locator"], dict) or not row["locator"]:
            problems.append(f"INVALID matrix row {label}: locator must be a non-empty object")
    return problems


def _scan_config_file(data: dict[str, Any], relative: str, group: str) -> list[ExecutablePath]:
    paths: list[ExecutablePath] = []
    execution = data.get("execution")
    if isinstance(execution, dict):
        for index, probe in enumerate(_dict_items(execution.get("probes"))):
            key_path = f"execution.probes[{index}]"
            probe_type = str(probe.get("type", ""))
            kind = "command-probe" if probe_type == "command" else "typed-probe-shell-fragment"
            paths.append(
                _config_path(
                    relative,
                    key_path,
                    kind,
                    f"probe type {probe_type!r}",
                    {
                        "probe": probe,
                        "evidence_markers": execution.get("evidence_markers", []),
                        "success_indicators": data.get("success_indicators", []),
                    },
                    discriminator=f"type={_slug(probe_type)}",
                )
            )
        for index, call in enumerate(_dict_items(execution.get("api_calls"))):
            key_path = f"execution.api_calls[{index}]"
            verb = str(call.get("verb", "list"))
            resource = str(call.get("resource", call.get("tool", "unspecified")))
            paths.append(
                _config_path(
                    relative,
                    key_path,
                    "kubernetes-api-operation",
                    f"API operation {verb} {resource}",
                    {
                        "api_call": call,
                        "evidence_markers": execution.get("evidence_markers", []),
                        "success_indicators": data.get("success_indicators", []),
                    },
                    discriminator=f"{_slug(verb)}-{_slug(resource)}",
                )
            )

    if group == "exploits":
        for test_index, test in enumerate(_dict_items(data.get("tests"))):
            for probe_index, probe in enumerate(_dict_items(test.get("probes"))):
                key_path = f"tests[{test_index}].probes[{probe_index}]"
                probe_type = str(probe.get("type", ""))
                kind = "command-probe" if probe_type == "command" else "typed-probe-shell-fragment"
                paths.append(
                    _config_path(
                        relative,
                        key_path,
                        kind,
                        f"probe type {probe_type!r} in {test.get('name', 'unnamed test')}",
                        {
                            "test_name": test.get("name", "Unnamed test"),
                            "probe": probe,
                            "evidence_markers": test.get("evidence_markers", []),
                        },
                        discriminator=f"type={_slug(probe_type)}",
                    )
                )

    paths.extend(_scan_embedded_config(data, relative))
    return paths


def _scan_embedded_config(data: dict[str, Any], relative: str) -> list[ExecutablePath]:
    paths: list[ExecutablePath] = []

    def walk(value: Any, key_path: str) -> None:
        if isinstance(value, dict):
            patch_vector = _json_patch_vector_operation(value)
            if patch_vector is not None:
                vector_key, path_form = patch_vector
                paths.append(
                    _config_path(
                        relative,
                        key_path,
                        "embedded-workload-command",
                        f"JSON Patch workload {vector_key} {path_form} operation",
                        {"patch_operation": value},
                        discriminator=f"json-patch-{vector_key}",
                    )
                )

            is_configmap = value.get("kind") == "ConfigMap"
            if is_configmap:
                for section in ("data", "stringData", "binaryData"):
                    entries = value.get(section)
                    if not isinstance(entries, dict):
                        continue
                    for filename, text in entries.items():
                        filename_text = str(filename)
                        if filename_text in {"run", "script"}:
                            continue
                        if not isinstance(text, str) or not text.strip():
                            continue
                        shell_like = _looks_like_configmap_script(filename_text, text)
                        script_path = (
                            f"{key_path}.{section}.{filename}"
                            if key_path
                            else f"{section}.{filename}"
                        )
                        paths.append(
                            _config_path(
                                relative,
                                script_path,
                                "embedded-shell-fragment"
                                if shell_like
                                else "unresolved-execution-surface",
                                (
                                    f"ConfigMap script data key {filename}"
                                    if shell_like
                                    else f"unresolved ConfigMap data key {filename}"
                                ),
                                {str(filename): text},
                                discriminator=f"configmap-{_slug(str(filename))}",
                            )
                        )

            command = value.get("command")
            args = value.get("args")
            if _executable_vector(command) or _executable_vector(args):
                vector_key = "command" if _executable_vector(command) else "args"
                vector_path = f"{key_path}.{vector_key}" if key_path else vector_key
                if not _inside_probe_list(vector_path):
                    material = {"command": command, "args": args}
                    paths.append(
                        _config_path(
                            relative,
                            vector_path,
                            "embedded-workload-command",
                            f"embedded workload {vector_key}",
                            material,
                            discriminator=vector_key,
                        )
                    )
            for key, child in value.items():
                child_path = f"{key_path}.{key}" if key_path else str(key)
                if (
                    key in {"run", "script"}
                    and isinstance(child, str)
                    and child.strip()
                    and not _inside_probe_list(child_path)
                ):
                    paths.append(
                        _config_path(
                            relative,
                            child_path,
                            "embedded-shell-fragment",
                            f"embedded shell field {key}",
                            {key: child},
                            discriminator=key,
                        )
                    )
                walk(child, child_path)
        elif isinstance(value, list):
            for index, child in enumerate(value):
                walk(child, f"{key_path}[{index}]")

    walk(data, "")
    return paths


def _json_patch_vector_operation(value: dict[str, Any]) -> tuple[str, str] | None:
    path = value.get("path")
    if not isinstance(path, str):
        return None
    return _json_patch_vector_path(path)


def _json_patch_vector_path(path: str) -> tuple[str, str] | None:
    tokens = _json_pointer_tokens(path)
    container_scope = {"containers", "initContainers", "ephemeralContainers"}
    for index, token in enumerate(tokens):
        if token not in {"command", "args"}:
            continue
        if not any(scope in container_scope for scope in tokens[:index]):
            continue
        if index == len(tokens) - 1:
            return token, "vector"
        if index == len(tokens) - 2 and tokens[index + 1] == "-":
            return token, "append"
        return token, "element"
    return None


def _json_pointer_tokens(path: str) -> list[str]:
    if not path.startswith("/"):
        return []
    return [token.replace("~1", "/").replace("~0", "~") for token in path.split("/")[1:]]


def _looks_like_configmap_script(filename: str, text: str) -> bool:
    if not text.strip():
        return False
    if filename.endswith((".sh", ".bash")) or text.lstrip().startswith("#!"):
        return True
    lines = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    bare_command_lines = 0
    for line in lines:
        if _SHELL_STRUCTURAL_HINT.search(line):
            return True
        try:
            tokens = shlex.split(line, comments=False, posix=True)
        except ValueError:
            continue
        if not tokens:
            continue
        command_index = 0
        while command_index < len(tokens) and _SHELL_ASSIGNMENT_RE.match(tokens[command_index]):
            command_index += 1
        if command_index >= len(tokens):
            continue
        command = tokens[command_index]
        if not _SHELL_COMMAND_WORD_RE.fullmatch(command):
            continue
        if len(tokens) > command_index + 1 or "/" in command or command.startswith("."):
            return True
        bare_command_lines += 1
    return bare_command_lines > 0


def _config_path(
    relative: str,
    key_path: str,
    kind: str,
    detail: str,
    material: Any,
    *,
    discriminator: str,
) -> ExecutablePath:
    identity = f"config:{relative}#/{key_path}:{discriminator}"
    return ExecutablePath(
        stable_identity=identity,
        executable_kind=kind,
        locator=f"{relative}#{key_path}",
        fingerprint=_canonical_fingerprint(material),
        detail=detail,
    )


def _inside_probe_list(key_path: str) -> bool:
    return ".probes[" in key_path or key_path.startswith("probes[")


def _executable_vector(value: Any) -> bool:
    if isinstance(value, list):
        return bool(value) and all(isinstance(item, str) for item in value)
    return isinstance(value, str) and bool(value.strip())


def _dict_items(value: Any) -> Iterator[dict[str, Any]]:
    if not isinstance(value, list):
        return
    for item in value:
        if isinstance(item, dict):
            yield item


def _canonical_fingerprint(value: Any) -> str:
    encoded = json.dumps(_jsonable(value), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _jsonable(child) for key, child in value.items()}
    if isinstance(value, list):
        return [_jsonable(child) for child in value]
    if isinstance(value, tuple):
        return [_jsonable(child) for child in value]
    if isinstance(value, str | int | float | bool) or value is None:
        return value
    return repr(value)


def _canonical_dump(node: object) -> str:
    """Dump an AST without the fields that differ between Python versions."""
    if isinstance(node, ast.AST):
        fields = [
            f"{name}={_canonical_dump(value)}"
            for name, value in ast.iter_fields(node)
            if name != "type_params" and value is not None and value != []
        ]
        return f"{type(node).__name__}({', '.join(fields)})"
    if isinstance(node, list):
        return f"[{', '.join(_canonical_dump(item) for item in node)}]"
    return repr(node)


def _ast_fingerprint(node: ast.AST) -> str:
    return hashlib.sha256(_canonical_dump(node).encode("utf-8")).hexdigest()


def _ast_combined_fingerprint(*nodes: ast.AST) -> str:
    encoded = json.dumps(
        [_canonical_dump(node) for node in nodes],
        separators=(",", ":"),
    )
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _slug(value: str, limit: int = 48) -> str:
    slug = _SLUG_UNSAFE.sub("-", value.strip()).strip("-").lower()
    return (slug or "dynamic")[:limit]


def _command_aliases(tree: ast.Module) -> tuple[set[str], set[str], dict[str, str]]:
    """Resolve subprocess and os command aliases without importing the module."""
    subprocess_names: set[str] = set()
    os_names: set[str] = set()
    from_imports: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                if alias.name == "subprocess" or alias.name.startswith("subprocess."):
                    subprocess_names.add(local)
                if alias.name == "os":
                    os_names.add(local)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                local = alias.asname or alias.name
                if node.module == "subprocess" and alias.name in _SUBPROCESS_FUNCS:
                    from_imports[local] = f"subprocess.{alias.name}"
                elif node.module == "os" and alias.name in _OS_EXEC_FUNCS:
                    from_imports[local] = f"os.{alias.name}"
    return subprocess_names, os_names, from_imports


def _execution_reference_aliases(tree: ast.Module) -> dict[str, str]:
    """Resolve simple module-local aliases of execution primitives."""
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.ImportFrom):
            continue
        for alias in node.names:
            if alias.name in _EXECUTABLE_REFERENCES:
                aliases[alias.asname or alias.name] = alias.name

    for _ in range(8):
        changed = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                pairs = [(target, node.value) for target in node.targets]
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                pairs = [(node.target, node.value)]
            else:
                continue
            for target, value in pairs:
                target_key = _reference_key(target)
                primitive = _assigned_execution_primitive(value, aliases)
                if target_key and primitive and aliases.get(target_key) != primitive:
                    aliases[target_key] = primitive
                    changed = True
        if not changed:
            break
    return aliases


def _assigned_execution_primitive(value: ast.expr, aliases: dict[str, str]) -> str | None:
    if isinstance(value, ast.Attribute) and value.attr in _EXECUTABLE_REFERENCES:
        return value.attr
    key = _reference_key(value)
    if key in _EXECUTABLE_REFERENCES:
        return key
    return aliases.get(key)


def _reference_key(expression: ast.expr) -> str:
    if isinstance(expression, ast.Name):
        return expression.id
    if isinstance(expression, ast.Attribute):
        return _call_name(expression)
    return ""


def _string_literals(expression: ast.AST) -> list[str]:
    if isinstance(expression, ast.Constant) and isinstance(expression.value, str):
        return [expression.value]
    if isinstance(expression, ast.List | ast.Tuple):
        return [text for item in expression.elts for text in _string_literals(item)]
    if isinstance(expression, ast.JoinedStr):
        return [text for item in expression.values for text in _string_literals(item)]
    if isinstance(expression, ast.BinOp) and isinstance(expression.op, ast.Add):
        return [*_string_literals(expression.left), *_string_literals(expression.right)]
    return []


def _module_constant_strings(tree: ast.Module) -> dict[str, tuple[str, ...]]:
    constants: dict[str, tuple[str, ...]] = {}
    for node in tree.body:
        value: ast.expr | None = None
        targets: list[ast.expr] = []
        if isinstance(node, ast.Assign):
            value = node.value
            targets = list(node.targets)
        elif isinstance(node, ast.AnnAssign):
            value = node.value
            targets = [node.target]
        if value is None:
            continue
        strings = tuple(_string_literals(value))
        if not strings:
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                constants[target.id] = strings
    return constants


def _binding_target_names(target: ast.expr) -> Iterator[str]:
    if isinstance(target, ast.Name):
        yield target.id
    elif isinstance(target, ast.Tuple | ast.List | ast.Starred):
        children = target.elts if isinstance(target, ast.Tuple | ast.List) else [target.value]
        for child in children:
            yield from _binding_target_names(child)


def _count_binding_construct(child: ast.AST, bindings: dict[str, int]) -> bool:
    if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
        bindings[child.name] += 1
        return True
    if isinstance(child, ast.Lambda):
        return True
    targets: list[ast.expr] = []
    if isinstance(child, ast.Assign):
        targets = list(child.targets)
    elif isinstance(child, ast.AnnAssign | ast.AugAssign):
        targets = [child.target]
    elif isinstance(child, ast.NamedExpr):
        targets = [child.target]
    elif isinstance(child, ast.For | ast.AsyncFor):
        targets = [child.target]
    elif isinstance(child, ast.With | ast.AsyncWith):
        targets = [item.optional_vars for item in child.items if item.optional_vars is not None]
    for target in targets:
        for name in _binding_target_names(target):
            bindings[name] += 1
    if isinstance(child, ast.ExceptHandler) and child.name:
        bindings[child.name] += 1
    if isinstance(child, ast.Import | ast.ImportFrom):
        for alias in child.names:
            bindings[alias.asname or alias.name.split(".", 1)[0]] += 1
    if isinstance(child, ast.MatchAs | ast.MatchStar) and child.name:
        bindings[child.name] += 1
    if isinstance(child, ast.MatchMapping) and child.rest:
        bindings[child.rest] += 1
    return False


def _scope_bindings(root: ast.AST) -> dict[str, int]:
    bindings: dict[str, int] = defaultdict(int)

    def visit(node: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            if _count_binding_construct(child, bindings):
                continue
            visit(child)

    visit(root)
    return bindings


def _module_constant_expressions(tree: ast.Module) -> dict[str, ast.expr]:
    assignments: dict[str, list[ast.expr]] = defaultdict(list)
    for node in tree.body:
        value: ast.expr | None = None
        targets: list[ast.expr] = []
        if isinstance(node, ast.Assign):
            value = node.value
            targets = list(node.targets)
        elif isinstance(node, ast.AnnAssign):
            value = node.value
            targets = [node.target]
        if value is None:
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                assignments[target.id].append(value)
    bindings = _scope_bindings(tree)
    return {
        name: values[0]
        for name, values in assignments.items()
        if len(values) == 1 and bindings.get(name) == 1
    }


def _function_assignments(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> dict[str, ast.expr]:
    assignments: dict[str, list[ast.expr]] = defaultdict(list)

    def visit(node: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(
                child, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Lambda
            ):
                continue
            value: ast.expr | None = None
            targets: list[ast.expr] = []
            if isinstance(child, ast.Assign):
                value = child.value
                targets = list(child.targets)
            elif isinstance(child, ast.AnnAssign):
                value = child.value
                targets = [child.target]
            if value is not None:
                for target in targets:
                    if isinstance(target, ast.Name):
                        assignments[target.id].append(value)
            visit(child)

    visit(function)
    bindings = _scope_bindings(function)
    return {
        name: values[0]
        for name, values in assignments.items()
        if len(values) == 1 and bindings.get(name) == 1
    }


def _function_return_expressions(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> list[ast.expr]:
    returns: list[ast.expr] = []

    def visit(node: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(
                child, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Lambda
            ):
                continue
            if isinstance(child, ast.Return) and child.value is not None:
                returns.append(child.value)
            visit(child)

    visit(function)
    return returns


def _iter_function_scope_nodes(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> Iterator[ast.AST]:
    """Yield nodes in one function without entering nested function or class scopes."""

    def visit(node: ast.AST) -> Iterator[ast.AST]:
        for child in ast.iter_child_nodes(node):
            if isinstance(
                child, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Lambda
            ):
                continue
            yield child
            yield from visit(child)

    yield from visit(function)


def _ast_static_string(expression: ast.expr) -> str | None:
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
        left = _ast_static_string(expression.left)
        right = _ast_static_string(expression.right)
        if left is not None and right is not None:
            return left + right
    return None


def _mutation_key(target: ast.expr) -> str | None:
    if isinstance(target, ast.Subscript):
        key = target.slice
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            return key.value
    if isinstance(target, ast.Attribute):
        return target.attr
    return None


def _iter_mutation_targets(target: ast.expr) -> Iterator[ast.expr]:
    if isinstance(target, ast.Subscript | ast.Attribute):
        yield target
    elif isinstance(target, ast.Tuple | ast.List):
        for child in target.elts:
            yield from _iter_mutation_targets(child)
    elif isinstance(target, ast.Starred):
        yield from _iter_mutation_targets(target.value)


def _iter_assignments(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> Iterator[tuple[ast.stmt, list[ast.expr], ast.expr]]:
    for node in _iter_function_scope_nodes(function):
        if isinstance(node, ast.Assign):
            yield node, list(node.targets), node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            yield node, [node.target], node.value
        elif isinstance(node, ast.AugAssign):
            yield node, [node.target], node.value


def _mutation_call_items(node: ast.AST) -> Iterator[tuple[str, ast.expr]]:
    if not isinstance(node, ast.Call):
        return
    if isinstance(node.func, ast.Attribute) and node.func.attr == "update":
        if node.args:
            first = node.args[0]
            if isinstance(first, ast.Dict):
                for key_node, value in zip(first.keys, first.values, strict=True):
                    if isinstance(key_node, ast.Constant) and isinstance(key_node.value, str):
                        yield key_node.value, value
            elif isinstance(first, ast.List | ast.Tuple):
                for item in first.elts:
                    if (
                        isinstance(item, ast.Tuple)
                        and len(item.elts) == 2
                        and isinstance(item.elts[0], ast.Constant)
                        and isinstance(item.elts[0].value, str)
                    ):
                        yield item.elts[0].value, item.elts[1]
        for keyword in node.keywords:
            if keyword.arg is not None:
                yield keyword.arg, keyword.value
    elif isinstance(node.func, ast.Attribute) and node.func.attr in {
        "setdefault",
        "__setitem__",
        "__setattr__",
    }:
        if (
            node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
            and len(node.args) > 1
        ):
            yield node.args[0].value, node.args[1]
    elif isinstance(node.func, ast.Name) and node.func.id == "setattr":
        if (
            len(node.args) > 2
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
        ):
            yield node.args[1].value, node.args[2]


def _is_mutation_form_call(node: ast.Call) -> bool:
    if isinstance(node.func, ast.Attribute):
        return node.func.attr in {"update", "setdefault", "__setitem__", "__setattr__"}
    return isinstance(node.func, ast.Name) and node.func.id == "setattr"


def _mutation_call_form(node: ast.Call) -> str:
    if isinstance(node.func, ast.Attribute):
        return f"{node.func.attr} mutation"
    if isinstance(node.func, ast.Name):
        return f"{node.func.id} mutation"
    return "mutation"


def _function_index(
    tree: ast.Module,
) -> dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]]:
    functions: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]] = defaultdict(list)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            functions[node.name].append(node)
    return functions


def _class_vector_layouts(tree: ast.Module) -> dict[str, _VectorClassLayout]:
    layouts: dict[str, _VectorClassLayout] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        generated = _is_dataclass(node) or _is_namedtuple_class(node)
        positions: dict[str, int] = {}
        position = 0
        for statement in node.body:
            if not isinstance(statement, ast.AnnAssign) or not isinstance(
                statement.target, ast.Name
            ):
                continue
            if _is_classvar(statement.annotation) or not _field_init_enabled(statement.value):
                continue
            if (
                generated
                and statement.target.id in {"command", "args"}
                and _vector_annotation_shape(statement.annotation)
            ):
                positions[statement.target.id] = position
            if generated:
                position += 1
        layouts[node.name] = _VectorClassLayout(generated, positions)
    return layouts


def _is_dataclass(node: ast.ClassDef) -> bool:
    for decorator in node.decorator_list:
        expression = decorator.func if isinstance(decorator, ast.Call) else decorator
        if _call_name(expression).rsplit(".", 1)[-1] == "dataclass":
            return True
    return False


def _is_namedtuple_class(node: ast.ClassDef) -> bool:
    return any(_call_name(base).rsplit(".", 1)[-1] == "NamedTuple" for base in node.bases)


def _is_classvar(annotation: ast.expr) -> bool:
    return any(
        (isinstance(node, ast.Name) and node.id == "ClassVar")
        or (isinstance(node, ast.Attribute) and node.attr == "ClassVar")
        for node in ast.walk(annotation)
    )


def _vector_annotation_shape(annotation: ast.expr) -> bool:
    vector_names = {"list", "List", "Sequence", "tuple", "Tuple", "str", "Iterable", "Any"}
    return any(
        (isinstance(node, ast.Name) and node.id in vector_names)
        or (isinstance(node, ast.Attribute) and node.attr in vector_names)
        for node in ast.walk(annotation)
    )


def _field_init_enabled(value: ast.expr | None) -> bool:
    if not isinstance(value, ast.Call):
        return True
    if _call_name(value.func).rsplit(".", 1)[-1] != "field":
        return True
    return not any(
        keyword.arg == "init"
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value is False
        for keyword in value.keywords
    )


def _probe_related_function_names(
    functions_by_name: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]],
) -> set[str]:
    related: set[str] = set()
    for name, functions in functions_by_name.items():
        if any(
            isinstance(node, ast.Call) and _call_name(node.func).endswith("probe_pod_manifest")
            for function in functions
            for node in ast.walk(function)
        ):
            related.add(name)

    for _ in range(8):
        changed = False
        for caller_name in tuple(related):
            for caller in functions_by_name.get(caller_name, []):
                for node in ast.walk(caller):
                    if not isinstance(node, ast.Call):
                        continue
                    callee_name = _call_name(node.func).rsplit(".", 1)[-1]
                    if callee_name in functions_by_name and callee_name not in related:
                        related.add(callee_name)
                        changed = True
        if not changed:
            break
    return related


class _PythonScanner(ast.NodeVisitor):
    """AST visitor for logical executable paths."""

    def __init__(
        self,
        tree: ast.Module,
        module: str,
        locator_file: str,
        vector_class_layouts: dict[str, _VectorClassLayout] | None = None,
    ) -> None:
        self.tree = tree
        self.module = module
        self.locator_file = locator_file
        self.paths: list[ExecutablePath] = []
        self.vector_class_layouts = dict(vector_class_layouts or {})
        self.vector_class_layouts.update(_class_vector_layouts(tree))
        self.scope: list[str] = []
        self.function_stack: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
        self.occurrences: dict[str, int] = defaultdict(int)
        self.subprocess_names, self.os_names, self.command_from_imports = _command_aliases(tree)
        self.execution_aliases = _execution_reference_aliases(tree)
        self.module_constants = _module_constant_strings(tree)
        self.module_constant_expressions = _module_constant_expressions(tree)
        self.parents: dict[ast.AST, ast.AST] = {
            child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)
        }
        self.functions_by_name = _function_index(tree)
        self.probe_related_function_names = _probe_related_function_names(self.functions_by_name)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        outer_functions = self.function_stack
        if outer_functions:
            self.function_stack = []
        qualname = ".".join([*self.scope, node.name])
        self._scan_vector_field_declarations(node, qualname)
        self.scope.append(node.name)
        try:
            self.generic_visit(node)
        finally:
            self.scope.pop()
            self.function_stack = outer_functions

    def _scan_vector_field_declarations(self, node: ast.ClassDef, qualname: str) -> None:
        for statement in node.body:
            targets: list[ast.expr] = []
            if isinstance(statement, ast.AnnAssign):
                targets = [statement.target]
            elif isinstance(statement, ast.Assign):
                targets = list(statement.targets)
            for target in targets:
                if not isinstance(target, ast.Name) or target.id not in {"command", "args"}:
                    continue
                if isinstance(statement, ast.AnnAssign):
                    if not _vector_annotation_shape(statement.annotation):
                        continue
                elif isinstance(statement, ast.Assign) and not _possibly_executable_vector(
                    statement.value
                ):
                    continue
                self._add(
                    stable_key=f"field/{target.id}",
                    kind="unresolved-execution-surface",
                    detail=f"Python {target.id} vector field declared on class {node.name}",
                    material=statement,
                    qualname=qualname,
                )

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id.endswith("PRELUDE"):
                self._add(
                    stable_key=f"constant/{target.id}",
                    kind="shell-prelude",
                    detail=f"shared shell prelude constant {target.id}",
                    material=node,
                )
        self._visit_probe_type_assignment(node, list(node.targets), node.value)
        self._visit_patch_path_assignment(node, list(node.targets), node.value)
        self._visit_module_vector_assignment(node, list(node.targets), node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self._visit_probe_type_assignment(node, [node.target], node.value)
            self._visit_patch_path_assignment(node, [node.target], node.value)
            self._visit_module_vector_assignment(node, [node.target], node.value)
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self._visit_probe_type_assignment(node, [node.target], node.value)
        self._visit_patch_path_assignment(node, [node.target], node.value)
        self._visit_module_vector_assignment(node, [node.target], node.value)
        self.generic_visit(node)

    def _visit_probe_type_assignment(
        self,
        node: ast.stmt,
        targets: list[ast.expr],
        value: ast.expr,
    ) -> None:
        function = self.function_stack[-1] if self.function_stack else None
        for target in targets:
            for mutation_target in _iter_mutation_targets(target):
                key = self._resolved_mutation_key(mutation_target, function)
                if key != "type" or not isinstance(mutation_target, ast.Subscript | ast.Attribute):
                    continue
                probe_shape = self._probe_mutation_shape(value, mutation_target.value)
                if probe_shape is not None:
                    self._add_probe_shape_row(node, probe_shape, origin="mutation")

    def _visit_patch_path_assignment(
        self,
        node: ast.stmt,
        targets: list[ast.expr],
        value: ast.expr,
    ) -> None:
        function = self.function_stack[-1] if self.function_stack else None
        for target in targets:
            for mutation_target in _iter_mutation_targets(target):
                key = self._resolved_mutation_key(mutation_target, function)
                if key != "path" or not isinstance(mutation_target, ast.Subscript | ast.Attribute):
                    continue
                self._add_python_patch_vector_row(node, value, function, origin="mutation")

    def _visit_probe_type_mutation_call(self, node: ast.Call) -> None:
        if not _is_mutation_form_call(node):
            return
        function = self.function_stack[-1] if self.function_stack else None
        object_expression = self._mutation_call_object(node)
        for key, value in self._resolved_mutation_call_items(node, function):
            if key != "type":
                continue
            probe_shape = self._probe_mutation_shape(value, object_expression)
            if probe_shape is not None:
                self._add_probe_shape_row(node, probe_shape, origin="mutation")

    def _visit_patch_path_mutation_call(self, node: ast.Call) -> None:
        if not _is_mutation_form_call(node):
            return
        function = self.function_stack[-1] if self.function_stack else None
        for key, value in self._resolved_mutation_call_items(node, function):
            if key == "path":
                self._add_python_patch_vector_row(node, value, function, origin="mutation")

    def _mutation_call_object(self, node: ast.Call) -> ast.expr | None:
        if isinstance(node.func, ast.Attribute):
            return node.func.value
        if isinstance(node.func, ast.Name) and node.func.id == "setattr" and node.args:
            return node.args[0]
        return None

    def _probe_mutation_shape(
        self,
        value: ast.expr,
        object_expression: ast.expr | None,
    ) -> tuple[str, str | None] | None:
        function = self.function_stack[-1] if self.function_stack else None
        probe_type = self._resolve_kind_value(value, function)
        if probe_type == "command":
            return "command", probe_type
        if probe_type in _PROBE_TYPES:
            return "typed", probe_type
        plausible = self._probe_object_plausible(object_expression, function)
        if probe_type is not None and plausible:
            return "typed", probe_type
        if probe_type is None and plausible:
            return "unresolved", None
        return None

    def _probe_object_plausible(
        self,
        object_expression: ast.expr | None,
        function: ast.FunctionDef | ast.AsyncFunctionDef | None,
    ) -> bool:
        if not isinstance(object_expression, ast.Name):
            return False
        target = self._name_target(object_expression.id, function)
        if isinstance(target, ast.Dict | ast.Call):
            entries = self._resolved_mapping_items(target, function)
            if any(key in _PROBE_PAYLOAD_KEYS for key in entries):
                return True
        return self._probe_name_has_payload_mutation(object_expression.id, function)

    def _probe_name_has_payload_mutation(
        self,
        name: str,
        function: ast.FunctionDef | ast.AsyncFunctionDef | None,
    ) -> bool:
        scope_node: ast.AST = function if function is not None else self.tree
        for node in ast.walk(scope_node):
            if isinstance(node, ast.Assign | ast.AnnAssign | ast.AugAssign):
                targets = list(node.targets) if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    for mutation_target in _iter_mutation_targets(target):
                        if not self._mutation_object_matches(mutation_target, name):
                            continue
                        key = self._resolved_mutation_key(mutation_target, function)
                        if key in _PROBE_PAYLOAD_KEYS:
                            return True
            elif isinstance(node, ast.Call) and _is_mutation_form_call(node):
                object_expression = self._mutation_call_object(node)
                if not isinstance(object_expression, ast.Name) or object_expression.id != name:
                    continue
                for key, _value in self._resolved_mutation_call_items(node, function):
                    if key in _PROBE_PAYLOAD_KEYS:
                        return True
        return False

    def _mutation_object_matches(self, mutation_target: ast.expr, name: str) -> bool:
        return (
            isinstance(mutation_target, ast.Subscript | ast.Attribute)
            and isinstance(mutation_target.value, ast.Name)
            and mutation_target.value.id == name
        )

    def _probe_node_receives_payload(
        self,
        node: ast.Dict | ast.Call,
        function: ast.FunctionDef | ast.AsyncFunctionDef | None,
    ) -> bool:
        parent = self.parents.get(node)
        targets: list[ast.expr] = []
        if isinstance(parent, ast.Assign) and parent.value is node:
            targets = list(parent.targets)
        elif isinstance(parent, ast.AnnAssign) and parent.value is node:
            targets = [parent.target]
        return any(
            isinstance(target, ast.Name)
            and self._probe_name_has_payload_mutation(target.id, function)
            for target in targets
        )

    def visit_Constant(self, node: ast.Constant) -> None:
        in_module_scope = not self.function_stack
        in_lambda_scope = self._inside_lambda_scope(node)
        if (
            (in_module_scope or in_lambda_scope)
            and isinstance(node.value, str)
            and node.value in {"command", "args"}
            and not self._dict_value_constant(node)
            and not self._key_definition_constant(node)
            and not self._probe_type_value_constant(node)
            and not self._supported_vector_key_context(node)
        ):
            material = self._nearest_statement(node)
            self._add(
                stable_key=f"fallback/{node.value}",
                kind="unresolved-execution-surface",
                detail=(
                    f"Python {node.value} vector evidence with unresolved dynamic argv "
                    "without visible workload evidence"
                ),
                material=material,
            )
        self.generic_visit(node)

    def _inside_lambda_scope(self, node: ast.AST) -> bool:
        if not self.function_stack:
            return False
        boundary = self.function_stack[-1]
        current = node
        while current in self.parents:
            parent = self.parents[current]
            if parent is boundary:
                return False
            if isinstance(parent, ast.Lambda):
                return True
            current = parent
        return False

    def _dict_value_constant(self, node: ast.Constant) -> bool:
        parent = self.parents.get(node)
        return isinstance(parent, ast.Dict) and node not in parent.keys

    def _key_definition_constant(self, node: ast.Constant) -> bool:
        parent = self.parents.get(node)
        return (isinstance(parent, ast.Assign) and parent.value is node) or (
            isinstance(parent, ast.AnnAssign) and parent.value is node
        )

    def _visit_module_vector_assignment(
        self,
        node: ast.stmt,
        targets: list[ast.expr],
        value: ast.expr,
    ) -> None:
        if self.function_stack:
            return
        for target in targets:
            for mutation_target in _iter_mutation_targets(target):
                key = self._resolved_vector_target_key(mutation_target, None)
                if key not in {"command", "args"} or not _possibly_executable_vector(value):
                    continue
                resolution = self._resolve_vector_expression(value, None)
                form = "subscript" if isinstance(mutation_target, ast.Subscript) else "attribute"
                detail = f"Python {key} vector inserted by {form}"
                if not resolution.resolved:
                    detail += " with unresolved dynamic argv"
                detail += " without visible workload evidence"
                fingerprint = None
                if resolution.evidence:
                    fingerprint = _ast_combined_fingerprint(node, *resolution.evidence)
                self._add(
                    stable_key=f"mutation/{key}",
                    kind="unresolved-execution-surface",
                    detail=detail,
                    material=node,
                    fingerprint=fingerprint,
                )

    def visit_Dict(self, node: ast.Dict) -> None:
        vector = self._dict_vector(node)
        if vector is not None:
            self._add_vector_row(node, vector)
        if not self._update_payload_dict(node):
            self._visit_python_patch_vector(node)
            probe_shape = self._probe_shape(node)
            if probe_shape is not None:
                self._add_probe_shape_row(node, probe_shape, origin="dict")
        self.generic_visit(node)

    def _update_payload_dict(self, node: ast.Dict) -> bool:
        parent = self.parents.get(node)
        return (
            isinstance(parent, ast.Call)
            and node in parent.args
            and isinstance(parent.func, ast.Attribute)
            and parent.func.attr == "update"
        )

    def _visit_python_patch_vector(self, node: ast.Dict | ast.Call) -> None:
        function = self.function_stack[-1] if self.function_stack else None
        entries = self._resolved_mapping_items(node, function)
        path_expression = entries.get("path")
        if "op" not in entries or path_expression is None:
            return
        self._add_python_patch_vector_row(node, path_expression, function, origin="dict")

    def _add_python_patch_vector_row(
        self,
        node: ast.AST,
        path_expression: ast.expr,
        function: ast.FunctionDef | ast.AsyncFunctionDef | None,
        *,
        origin: str,
    ) -> None:
        patch_path = self._resolve_kind_value(path_expression, function)
        if patch_path is None:
            return
        vector = _json_patch_vector_path(patch_path)
        if vector is None:
            return
        vector_key, form = vector
        self._add(
            stable_key=f"{origin}/json-patch-{vector_key}",
            kind="embedded-workload-command",
            detail=f"dynamic JSON Patch {vector_key} vector {form} operation",
            material=node,
        )

    def _resolved_mapping_items(
        self,
        node: ast.Dict | ast.Call,
        function: ast.FunctionDef | ast.AsyncFunctionDef | None,
    ) -> dict[str, ast.expr]:
        entries = dict(_mapping_items_ast(node))
        if isinstance(node, ast.Dict):
            for key_node, value in zip(node.keys, node.values, strict=False):
                if key_node is None or (
                    isinstance(key_node, ast.Constant) and isinstance(key_node.value, str)
                ):
                    continue
                key = self._resolve_kind_value(key_node, function)
                if key is not None and key not in entries:
                    entries[key] = value
        return entries

    def _probe_shape(self, node: ast.Dict | ast.Call) -> tuple[str, str | None] | None:
        function = self.function_stack[-1] if self.function_stack else None
        return self._probe_shape_in_function(node, function)

    def _probe_shape_in_function(
        self,
        node: ast.Dict | ast.Call,
        function: ast.FunctionDef | ast.AsyncFunctionDef | None,
    ) -> tuple[str, str | None] | None:
        entries = self._resolved_mapping_items(node, function)
        type_expression = entries.get("type")
        if type_expression is None:
            return None
        probe_type = self._resolve_kind_value(type_expression, function)
        has_probe_payload = any(
            key != "type" and key in _PROBE_PAYLOAD_KEYS for key in entries
        ) or self._probe_node_receives_payload(node, function)
        if probe_type == "command":
            return "command", probe_type
        if probe_type in _PROBE_TYPES or (probe_type is not None and has_probe_payload):
            return "typed", probe_type
        if probe_type is None and has_probe_payload:
            return "unresolved", None
        return None

    def _add_probe_shape_row(
        self,
        node: ast.AST,
        probe_shape: tuple[str, str | None],
        *,
        origin: str,
    ) -> None:
        shape, probe_type = probe_shape
        if shape == "command":
            kind = "command-probe"
            stable_key = f"{origin}/command-probe"
            detail = "Python raw command probe"
        elif shape == "typed":
            kind = "typed-probe-shell-fragment"
            stable_key = f"{origin}/typed-probe"
            detail = f"Python typed probe {probe_type!r}"
        else:
            kind = "unresolved-execution-surface"
            stable_key = f"{origin}/unresolved-probe"
            detail = "Python probe with unresolved type"
        self._add(
            stable_key=stable_key,
            kind=kind,
            detail=detail,
            material=node,
        )

    def _add_vector_row(
        self,
        node: ast.Dict | ast.Call,
        vector: tuple[str, _VectorResolution],
    ) -> None:
        vector_key, resolution = vector
        function = self.function_stack[-1] if self.function_stack else None
        constructor_state = self._function_constructor_state(function)
        if constructor_state == "none":
            detail = f"Python {vector_key} vector"
            if not resolution.resolved:
                detail += " with unresolved dynamic argv and no visible workload evidence"
            else:
                detail += " with no visible workload evidence"
            kind = "unresolved-execution-surface"
        else:
            detail = f"Python workload {vector_key} vector"
            if not resolution.resolved:
                detail += " with unresolved dynamic argv"
            kind = "embedded-workload-command"
        fingerprint = None
        if resolution.evidence:
            fingerprint = _ast_combined_fingerprint(node, *resolution.evidence)
        self._add(
            stable_key=f"dict/{vector_key}",
            kind=kind,
            detail=detail,
            material=node,
            fingerprint=fingerprint,
        )

    def _dict_vector(self, node: ast.Dict | ast.Call) -> tuple[str, _VectorResolution] | None:
        function = self.function_stack[-1] if self.function_stack else None
        parent = self.parents.get(node)
        if (
            isinstance(node, ast.Dict)
            and isinstance(parent, ast.Call)
            and node in parent.args
            and _is_mutation_form_call(parent)
            and any(
                key in {"command", "args"}
                for key, _ in self._resolved_mutation_call_items(parent, function)
            )
        ):
            return None
        return self._dict_vector_in_function(node, function)

    def _dict_vector_in_function(
        self,
        node: ast.Dict | ast.Call,
        function: ast.FunctionDef | ast.AsyncFunctionDef | None,
    ) -> tuple[str, _VectorResolution] | None:
        values = self._resolved_mapping_items(node, function)
        command = values.get("command")
        args = values.get("args")
        candidates: list[tuple[str, ast.expr]] = []
        if command is not None:
            candidates.append(("command", command))
        if args is not None:
            candidates.append(("args", args))
        states: list[tuple[str, ast.expr, _VectorResolution]] = []
        for key, expression in candidates:
            resolution = self._resolve_vector_expression(expression, function)
            if resolution.resolved or self._visible_vector_expression(expression):
                states.append((key, expression, resolution))
        if not states:
            return None
        selected = next((state for state in states if state[0] == "command"), states[0])
        active = [state for state in states if _possibly_executable_vector(state[1])]
        resolved = all(state[2].resolved for state in active)
        evidence: list[ast.AST] = []
        for _, _, resolution in active:
            for evidence_node in resolution.evidence:
                if not any(evidence_node is existing for existing in evidence):
                    evidence.append(evidence_node)
        return selected[0], _VectorResolution(resolved, tuple(evidence))

    def _resolve_vector_expression(
        self,
        expression: ast.expr,
        function: ast.FunctionDef | ast.AsyncFunctionDef | None,
    ) -> _VectorResolution:
        if _ast_executable_vector(expression):
            return _VectorResolution(True, ())
        if isinstance(expression, ast.Name):
            target = self._name_target(expression.id, function)
            if target is not None:
                return _VectorResolution(_ast_executable_vector(target), (target,))
        if (
            isinstance(expression, ast.Call)
            and isinstance(expression.func, ast.Name)
            and not expression.args
            and not expression.keywords
        ):
            functions = self.functions_by_name.get(expression.func.id, [])
            if (
                len(functions) == 1
                and any(candidate is functions[0] for candidate in self.tree.body)
                and _callable_without_arguments(functions[0])
            ):
                returns = _function_return_expressions(functions[0])
                resolved = len(returns) == 1 and _ast_executable_vector(returns[0])
                return _VectorResolution(resolved, (functions[0],))
        return _VectorResolution(False, ())

    def _local_assignments(
        self,
        function: ast.FunctionDef | ast.AsyncFunctionDef | None,
    ) -> dict[str, ast.expr]:
        if function is None:
            return {}
        return _function_assignments(function)

    def _name_target(
        self,
        name: str,
        function: ast.FunctionDef | ast.AsyncFunctionDef | None,
    ) -> ast.expr | None:
        target = self._local_assignments(function).get(name)
        if target is None:
            target = self.module_constant_expressions.get(name)
        return target

    def _resolve_kind_value(
        self,
        expression: ast.expr,
        function: ast.FunctionDef | ast.AsyncFunctionDef | None,
    ) -> str | None:
        value = _ast_static_string(expression)
        if value is not None:
            return value
        if isinstance(expression, ast.Name):
            target = self._name_target(expression.id, function)
            if target is not None:
                return _ast_static_string(target)
        return None

    def _resolved_mutation_key(
        self,
        target: ast.expr,
        function: ast.FunctionDef | ast.AsyncFunctionDef | None,
    ) -> str | None:
        key = _mutation_key(target)
        if key is not None:
            return key
        if isinstance(target, ast.Subscript):
            return self._resolve_kind_value(target.slice, function)
        return None

    def _resolved_mutation_call_items(
        self,
        node: ast.Call,
        function: ast.FunctionDef | ast.AsyncFunctionDef | None,
    ) -> Iterator[tuple[str, ast.expr]]:
        if isinstance(node.func, ast.Attribute) and node.func.attr == "update":
            if node.args:
                first = node.args[0]
                if isinstance(first, ast.Dict):
                    for key_node, value in zip(first.keys, first.values, strict=True):
                        if key_node is not None:
                            key = self._resolve_kind_value(key_node, function)
                            if key is not None:
                                yield key, value
                elif isinstance(first, ast.List | ast.Tuple):
                    for item in first.elts:
                        if isinstance(item, ast.Tuple) and len(item.elts) == 2:
                            key = self._resolve_kind_value(item.elts[0], function)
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
                key = self._resolve_kind_value(node.args[0], function)
                if key is not None:
                    yield key, node.args[1]
        elif isinstance(node.func, ast.Name) and node.func.id == "setattr":
            if len(node.args) > 2:
                key = self._resolve_kind_value(node.args[1], function)
                if key is not None:
                    yield key, node.args[2]

    def _function_constructor_state(
        self,
        function: ast.FunctionDef | ast.AsyncFunctionDef | None,
    ) -> str:
        if function is None:
            return "none"
        unknown_kind = False
        has_pod = False
        has_workload = False
        has_structure = False
        for node in _iter_function_scope_nodes(function):
            if isinstance(node, ast.Call):
                terminal = _call_name(node.func).rsplit(".", 1)[-1]
                model_kind = _WORKLOAD_MODEL_KINDS.get(terminal)
                if model_kind == "Pod":
                    has_pod = True
                elif model_kind in _WORKLOAD_KINDS:
                    has_workload = True
                elif terminal in _WORKLOAD_STRUCTURE_MODELS:
                    has_structure = True
                for mutation_key, mutation_value in self._resolved_mutation_call_items(
                    node, function
                ):
                    if mutation_key == "kind":
                        resolved = self._resolve_kind_value(mutation_value, function)
                        if resolved is None:
                            unknown_kind = True
                        elif resolved == "Pod":
                            has_pod = True
                        elif resolved in _WORKLOAD_KINDS:
                            has_workload = True
                    elif mutation_key in _CONSTRUCTOR_STRUCTURE_KEYS:
                        has_structure = True
                keyword_items = {
                    keyword.arg: keyword.value
                    for keyword in node.keywords
                    if keyword.arg is not None
                }
                if "kind" in keyword_items:
                    resolved = self._resolve_kind_value(keyword_items["kind"], function)
                    if resolved is None:
                        unknown_kind = True
                    elif resolved == "Pod":
                        has_pod = True
                    elif resolved in _WORKLOAD_KINDS:
                        has_workload = True
                if any(key in _CONSTRUCTOR_STRUCTURE_KEYS for key in keyword_items):
                    has_structure = True
            if isinstance(node, ast.Dict | ast.Call):
                items = dict(_mapping_items_ast(node))
                if "kind" in items:
                    kind_value = self._resolve_kind_value(items["kind"], function)
                    if kind_value is None:
                        unknown_kind = True
                    elif kind_value == "Pod":
                        has_pod = True
                    elif kind_value in _WORKLOAD_KINDS:
                        has_workload = True
                if any(key in _CONSTRUCTOR_STRUCTURE_KEYS for key in items):
                    has_structure = True
        for _, targets, value in _iter_assignments(function):
            for target in targets:
                key = self._resolved_mutation_key(target, function)
                if key == "kind":
                    resolved = self._resolve_kind_value(value, function)
                    if resolved is None:
                        unknown_kind = True
                    elif resolved == "Pod":
                        has_pod = True
                    elif resolved in _WORKLOAD_KINDS:
                        has_workload = True
                elif key in _CONSTRUCTOR_STRUCTURE_KEYS:
                    has_structure = True
        if has_pod:
            return "pod"
        if has_workload:
            return "workload"
        if unknown_kind or has_structure:
            return "unknown"
        return "none"

    def _resolved_vector_target_key(
        self,
        target: ast.expr,
        function: ast.FunctionDef | ast.AsyncFunctionDef | None,
    ) -> str | None:
        key = self._resolved_mutation_key(target, function)
        if key in {"command", "args"}:
            return key
        if isinstance(target, ast.Subscript):
            return self._resolved_vector_target_key(target.value, function)
        return None

    def _vector_mutations(
        self,
        function: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> list[tuple[ast.AST, str, ast.expr, str]]:
        mutations: list[tuple[ast.AST, str, ast.expr, str]] = []
        for node in _iter_function_scope_nodes(function):
            if isinstance(node, ast.Assign | ast.AnnAssign | ast.AugAssign):
                if node.value is None:
                    continue
                if isinstance(node, ast.Assign):
                    targets = list(node.targets)
                else:
                    targets = [node.target]
                for target in targets:
                    for mutation_target in _iter_mutation_targets(target):
                        key = self._resolved_vector_target_key(mutation_target, function)
                        if key not in {"command", "args"}:
                            continue
                        form = (
                            "subscript"
                            if isinstance(mutation_target, ast.Subscript)
                            else "attribute"
                        )
                        mutations.append((node, key, node.value, form))
            elif isinstance(node, ast.Call):
                vector_method = self._vector_method_call_item(node, function)
                if vector_method is not None:
                    key, value, form = vector_method
                    mutations.append((node, key, value, form))
                for key, value in self._resolved_mutation_call_items(node, function):
                    if key in {"command", "args"}:
                        mutations.append((node, key, value, _mutation_call_form(node)))
        return mutations

    def _vector_method_call_item(
        self,
        node: ast.Call,
        function: ast.FunctionDef | ast.AsyncFunctionDef | None,
    ) -> tuple[str, ast.expr, str] | None:
        if not isinstance(node.func, ast.Attribute) or node.func.attr not in {
            "append",
            "extend",
            "insert",
        }:
            return None
        key = self._resolved_mutation_key(node.func.value, function)
        if key not in {"command", "args"}:
            return None
        argument_index = 1 if node.func.attr == "insert" else 0
        if len(node.args) <= argument_index:
            return None
        return key, node.args[argument_index], f"{node.func.attr} mutation"

    def _generic_vector_calls(
        self,
        function: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> list[tuple[ast.Call, str, ast.expr]]:
        vectors: list[tuple[ast.Call, str, ast.expr]] = []
        for node in _iter_function_scope_nodes(function):
            if not isinstance(node, ast.Call) or _is_mutation_form_call(node):
                continue
            if self._dict_vector_in_function(node, function) is not None:
                continue
            for keyword in node.keywords:
                key = keyword.arg
                if key in {"command", "args"} and _possibly_executable_vector(keyword.value):
                    vectors.append((node, key, keyword.value))
        return vectors

    def _positional_vector_call_item(self, node: ast.Call) -> tuple[str, ast.expr] | None:
        if not node.args or any(isinstance(argument, ast.Starred) for argument in node.args):
            return None
        terminal = _call_name(node.func).rsplit(".", 1)[-1]
        layout = self.vector_class_layouts.get(terminal)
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
            if _possibly_executable_vector(expression):
                return key, expression
        return None

    def _positional_vector_calls(
        self,
        function: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> list[tuple[ast.Call, str, ast.expr]]:
        return [
            (node, *vector)
            for node in _iter_function_scope_nodes(function)
            if isinstance(node, ast.Call) and (vector := self._positional_vector_call_item(node))
        ]

    def _visible_vector_expression(self, expression: ast.expr) -> bool:
        return _possibly_executable_vector(expression)

    def _function_constructor_vector_state(
        self,
        function: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> str:
        state = self._function_constructor_state(function)
        if state == "none":
            return "none"
        has_vector = (
            bool(self._vector_mutations(function))
            or bool(self._generic_vector_calls(function))
            or bool(self._positional_vector_calls(function))
            or bool(self._unsupported_vector_key_constants(function))
            or any(
                isinstance(node, ast.Dict | ast.Call)
                and self._dict_vector_in_function(node, function) is not None
                for node in _iter_function_scope_nodes(function)
            )
        )
        return state if has_vector else "none"

    def visit_Call(self, node: ast.Call) -> None:
        vector = self._dict_vector(node)
        if vector is not None:
            self._add_vector_row(node, vector)
        self._visit_python_patch_vector(node)
        probe_shape = self._probe_shape(node)
        if probe_shape is not None:
            self._add_probe_shape_row(node, probe_shape, origin="dict")
        call_name = _call_name(node.func)
        command_target = self._command_call_target(node)
        execution_reference = self._execution_reference(call_name)
        if execution_reference == "exec_in_pod":
            self._add_call(
                node,
                kind="remote-pod-exec",
                detail=f"pod exec with {_exec_command_label(node)} input",
                label=_exec_command_label(node),
            )
        elif execution_reference == "build_script":
            self._add_call(
                node,
                kind="dynamic-executable-path",
                detail=f"script construction from {_build_script_label(node)}",
                label=_build_script_label(node),
            )
        elif execution_reference == "run_command":
            kubectl = self._call_references_string(
                node, "kubectl"
            ) or self._enclosing_contains_string("kubectl")
            self._add_call(
                node,
                kind="kubectl-call" if kubectl else "local-subprocess",
                detail="kubectl subprocess" if kubectl else "local command runner use",
                label="kubectl" if kubectl else "command",
            )
        elif execution_reference == "create_guard_infrastructure_object":
            self._add_call(
                node,
                kind="probe-pod-create",
                detail="writer-based guard probe object creation",
                label="guard-object",
            )
        elif call_name.endswith("create_owned_object") and self._enclosing_uses_probe_manifest():
            self._add_call(
                node,
                kind="probe-pod-create",
                detail="writer-based owned probe pod creation",
                label="owned-probe",
            )
        elif command_target:
            self._add_call(
                node,
                kind="local-subprocess",
                detail=f"direct {command_target} call",
                label=command_target.replace(".", "-"),
            )
        elif call_name.endswith("create_namespaced_pod"):
            dry_run = _has_dry_run_all(node)
            self._add_call(
                node,
                kind="server-side-dry-run" if dry_run else "probe-pod-create",
                detail=(
                    "server-side admission dry-run pod creation"
                    if dry_run
                    else "network probe pod creation"
                ),
                label="dry-run" if dry_run else "probe-pod",
            )
        elif call_name.endswith("apply_patch"):
            self._add_call(
                node,
                kind="dynamic-executable-path",
                detail="dynamic JSON Patch application to a workload object",
                label="json-patch-application",
            )
        self._visit_probe_type_mutation_call(node)
        self._visit_patch_path_mutation_call(node)
        self._visit_positional_vector_call(node)
        self._visit_module_vector_call(node, direct_vector=vector is not None)
        self._visit_lambda_vector_call(node, direct_vector=vector is not None)
        self.generic_visit(node)

    def _visit_positional_vector_call(self, node: ast.Call) -> None:
        vector = self._positional_vector_call_item(node)
        if vector is None:
            return
        vector_key, expression = vector
        function = self.function_stack[-1] if self.function_stack else None
        resolution = self._resolve_vector_expression(expression, function)
        has_workload_evidence = self._function_constructor_state(function) != "none"
        call_name = _call_name(node.func) or "call"
        subject = "Python workload" if has_workload_evidence else "Python"
        detail = f"{subject} {vector_key} vector passed positionally to {call_name}"
        if not resolution.resolved:
            detail += " with unresolved dynamic argv"
        if not has_workload_evidence:
            detail += " without visible workload evidence"
        fingerprint = None
        if resolution.evidence:
            fingerprint = _ast_combined_fingerprint(node, *resolution.evidence)
        self._add(
            stable_key=f"positional-vector/{vector_key}",
            kind=(
                "embedded-workload-command"
                if has_workload_evidence
                else "unresolved-execution-surface"
            ),
            detail=detail,
            material=node,
            fingerprint=fingerprint,
        )

    def _visit_lambda_vector_call(self, node: ast.Call, *, direct_vector: bool) -> None:
        if not self.function_stack or not self._inside_lambda_scope(node):
            return
        function = self.function_stack[-1]
        vector_items: list[tuple[str, ast.expr, str, bool]] = []
        vector_method = self._vector_method_call_item(node, function)
        if vector_method is not None:
            key, value, form = vector_method
            vector_items.append((key, value, f"inserted by {form}", True))
        elif _is_mutation_form_call(node):
            for key, value in self._resolved_mutation_call_items(node, function):
                if key in {"command", "args"}:
                    vector_items.append(
                        (key, value, f"inserted by {_mutation_call_form(node)}", True)
                    )
        elif not direct_vector:
            for keyword in node.keywords:
                if keyword.arg in {"command", "args"} and _possibly_executable_vector(
                    keyword.value
                ):
                    vector_items.append(
                        (
                            keyword.arg,
                            keyword.value,
                            f"passed to {_call_name(node.func) or 'call'}",
                            False,
                        )
                    )
        has_workload_evidence = self._function_constructor_state(function) != "none"
        for key, expression, action, mutation_form in vector_items:
            resolution = self._resolve_vector_expression(expression, function)
            subject = "Python workload" if has_workload_evidence else "Python"
            detail = f"{subject} {key} vector {action}"
            if not resolution.resolved:
                detail += " with unresolved dynamic argv"
            if not has_workload_evidence:
                detail += " without visible workload evidence"
            fingerprint = None
            if resolution.evidence:
                fingerprint = _ast_combined_fingerprint(node, *resolution.evidence)
            self._add(
                stable_key=f"{'mutation' if mutation_form else 'call-vector'}/{key}",
                kind=(
                    "embedded-workload-command"
                    if has_workload_evidence
                    else "unresolved-execution-surface"
                ),
                detail=detail,
                material=node,
                fingerprint=fingerprint,
            )

    def _visit_module_vector_call(self, node: ast.Call, *, direct_vector: bool) -> None:
        if self.function_stack:
            return
        vector_items: list[tuple[str, ast.expr, str]] = []
        vector_method = self._vector_method_call_item(node, None)
        if vector_method is not None:
            key, value, form = vector_method
            vector_items.append((key, value, f"inserted by {form}"))
        elif _is_mutation_form_call(node):
            for key, value in self._resolved_mutation_call_items(node, None):
                if key in {"command", "args"}:
                    vector_items.append((key, value, f"inserted by {_mutation_call_form(node)}"))
        elif not direct_vector:
            for keyword in node.keywords:
                if keyword.arg in {"command", "args"} and _possibly_executable_vector(
                    keyword.value
                ):
                    vector_items.append(
                        (keyword.arg, keyword.value, f"passed to {_call_name(node.func) or 'call'}")
                    )
        for key, expression, action in vector_items:
            resolution = self._resolve_vector_expression(expression, None)
            detail = f"Python {key} vector {action}"
            if not resolution.resolved:
                detail += " with unresolved dynamic argv"
            detail += " without visible workload evidence"
            fingerprint = None
            if resolution.evidence:
                fingerprint = _ast_combined_fingerprint(node, *resolution.evidence)
            stable_key = (
                "mutation"
                if vector_method is not None or _is_mutation_form_call(node)
                else "call-vector"
            )
            self._add(
                stable_key=f"{stable_key}/{key}",
                kind="unresolved-execution-surface",
                detail=detail,
                material=node,
                fingerprint=fingerprint,
            )

    def _execution_reference(self, call_name: str) -> str | None:
        if call_name in self.execution_aliases:
            return self.execution_aliases[call_name]
        terminal = call_name.rsplit(".", 1)[-1]
        if terminal in _EXECUTABLE_REFERENCES:
            return terminal
        return self.execution_aliases.get(terminal)

    def _enclosing_uses_probe_manifest(self) -> bool:
        if not self.function_stack:
            return False
        function = self.function_stack[-1]
        if function.name in self.probe_related_function_names:
            return True
        return any(
            isinstance(node, ast.Call) and _call_name(node.func).endswith("probe_pod_manifest")
            for node in ast.walk(function)
        )

    def _call_references_string(self, call: ast.Call, needle: str) -> bool:
        expressions: list[ast.expr] = list(call.args)
        expressions.extend(keyword.value for keyword in call.keywords)
        return any(
            self._expression_references_string(expression, needle) for expression in expressions
        )

    def _expression_references_string(
        self, expression: ast.expr, needle: str, depth: int = 0
    ) -> bool:
        if depth > 4:
            return False
        if any(needle in text for text in _string_literals(expression)):
            return True
        if isinstance(expression, ast.Name):
            return any(needle in text for text in self.module_constants.get(expression.id, ()))
        if isinstance(expression, ast.Call):
            function_name = _call_name(expression.func).rsplit(".", 1)[-1]
            return any(
                self._function_contains_string(function, needle, depth + 1)
                for function in self.functions_by_name.get(function_name, [])
            )
        return any(
            self._expression_references_string(child, needle, depth + 1)
            for child in ast.iter_child_nodes(expression)
            if isinstance(child, ast.expr)
        )

    def _function_contains_string(
        self,
        function: ast.FunctionDef | ast.AsyncFunctionDef,
        needle: str,
        depth: int = 0,
    ) -> bool:
        if depth > 4:
            return False
        return any(
            isinstance(node, ast.Constant) and isinstance(node.value, str) and needle in node.value
            for node in ast.walk(function)
        )

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        qualname = ".".join([*self.scope, node.name])
        self._scan_function_definition(node, qualname)
        self.scope.append(node.name)
        self.function_stack.append(node)
        self.generic_visit(node)
        self.function_stack.pop()
        self.scope.pop()

    def _function_produces_probe_shapes(
        self,
        function: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> bool:
        probe_variables: set[str] = set()
        for node in _iter_function_scope_nodes(function):
            if isinstance(node, ast.Assign | ast.AnnAssign | ast.AugAssign):
                if node.value is None:
                    continue
                targets = list(node.targets) if isinstance(node, ast.Assign) else [node.target]
                if self._expression_contains_probe_shape(node.value, function):
                    for target in targets:
                        probe_variables.update(_binding_target_names(target))
                for target in targets:
                    for mutation_target in _iter_mutation_targets(target):
                        if (
                            isinstance(mutation_target, ast.Subscript | ast.Attribute)
                            and self._resolved_mutation_key(mutation_target, function) == "type"
                            and isinstance(mutation_target.value, ast.Name)
                        ):
                            probe_variables.add(mutation_target.value.id)
            elif isinstance(node, ast.Call):
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"append", "extend"}
                    and node.args
                    and self._expression_contains_probe_shape(node.args[0], function)
                    and isinstance(node.func.value, ast.Name)
                ):
                    probe_variables.add(node.func.value.id)
                object_expression = self._mutation_call_object(node)
                if isinstance(object_expression, ast.Name) and any(
                    key == "type" for key, _ in self._resolved_mutation_call_items(node, function)
                ):
                    probe_variables.add(object_expression.id)
        for expression in _function_return_expressions(function):
            if self._expression_contains_probe_shape(expression, function):
                return True
            if probe_variables and self._expression_references_names(expression, probe_variables):
                return True
        return False

    def _expression_contains_probe_shape(
        self,
        expression: ast.expr,
        function: ast.FunctionDef | ast.AsyncFunctionDef,
        depth: int = 0,
    ) -> bool:
        if depth > 4:
            return False
        if isinstance(expression, ast.Dict | ast.Call) and self._probe_shape_in_function(
            expression, function
        ):
            return True
        if isinstance(expression, ast.Name):
            target = self._name_target(expression.id, function)
            return target is not None and self._expression_contains_probe_shape(
                target, function, depth + 1
            )
        return any(
            self._expression_contains_probe_shape(child, function, depth + 1)
            for child in ast.iter_child_nodes(expression)
            if isinstance(child, ast.expr)
        )

    def _expression_references_names(self, expression: ast.expr, names: set[str]) -> bool:
        if isinstance(expression, ast.Name):
            return expression.id in names
        return any(
            self._expression_references_names(child, names)
            for child in ast.iter_child_nodes(expression)
            if isinstance(child, ast.expr)
        )

    def _scan_function_definition(
        self, node: ast.FunctionDef | ast.AsyncFunctionDef, qualname: str
    ) -> None:
        detail: str | None = None
        kind: str | None = None
        constructor_state = self._function_constructor_vector_state(node)
        if self.module == "kimera.container.make_vulnerable.probe_runner" and (
            node.name == "build_script" or node.name.startswith("_build_")
        ):
            kind = "script-generator"
            detail = f"probe shell generator {node.name}"
        elif node.name in {"build_tcp_probe_command", "build_http_probe_command"}:
            kind = "dynamic-executable-path"
            detail = f"measurement probe shell constructor {node.name}"
        elif constructor_state == "pod":
            kind = "probe-pod-manifest"
            detail = f"executable pod manifest constructor {node.name}"
        elif constructor_state == "workload":
            kind = "workload-constructor"
            detail = f"executable workload constructor {node.name}"
        elif constructor_state == "unknown":
            kind = "unresolved-execution-surface"
            detail = f"unresolved workload constructor {node.name}"
        elif self._function_produces_probe_shapes(node):
            kind = "dynamic-executable-path"
            detail = f"dynamic typed-probe constructor {node.name}"
        elif self.module == "kimera.container.core.k8s_exec" and node.name == "exec_in_pod":
            kind = "remote-pod-exec"
            detail = "central /bin/sh -c pod-exec transport"
        elif (
            self.module.startswith("kimera.container.validation")
            and node.name.startswith("validate_")
            and node.name != "validate_controls"
        ):
            kind = "validation-path"
            detail = f"validation entry point {node.name}"
        elif _function_calls_suffix(node, "validate_exploit_yaml"):
            kind = "dynamic-executable-path"
            detail = "generated exploit-patch YAML generation and validation"
        elif _function_delegates_to_suffix(node, "apply_exploit_patch_file"):
            kind = "dynamic-executable-path"
            detail = "exploit-patch application entry point"
        elif _function_applies_patch_file(node):
            kind = "dynamic-executable-path"
            detail = "file-driven exploit-patch application"
        elif _returns_shell_like_text(node):
            kind = "dynamic-executable-path"
            detail = f"shell constructor {node.name}"

        if kind is not None and detail is not None:
            self._add(
                stable_key="function",
                kind=kind,
                detail=detail,
                material=node,
                qualname=qualname,
            )

        self._add_vector_mutation_rows(node, qualname, constructor_state)

        if self.module not in {
            "kimera.container.make_vulnerable.probe_runner",
            "kimera.container.make_vulnerable.probe_prelude",
        } and _references_prelude(node):
            self._add(
                stable_key="prelude-composition",
                kind="dynamic-executable-path",
                detail=f"{qualname} embeds the shared shell prelude",
                material=node,
                qualname=qualname,
            )

    def _add_vector_mutation_rows(
        self,
        function: ast.FunctionDef | ast.AsyncFunctionDef,
        qualname: str,
        constructor_state: str,
    ) -> None:
        has_workload_evidence = constructor_state != "none"
        for statement, vector_key, expression, form in self._vector_mutations(function):
            if not _possibly_executable_vector(expression):
                continue
            resolution = self._resolve_vector_expression(expression, function)
            subject = "Python workload" if has_workload_evidence else "Python"
            detail = f"{subject} {vector_key} vector inserted by {form}"
            if not resolution.resolved:
                detail += " with unresolved dynamic argv"
            if not has_workload_evidence:
                detail += " without visible workload evidence"
            fingerprint = None
            if resolution.evidence:
                fingerprint = _ast_combined_fingerprint(statement, *resolution.evidence)
            self._add(
                stable_key=f"mutation/{vector_key}",
                kind=(
                    "embedded-workload-command"
                    if has_workload_evidence
                    else "unresolved-execution-surface"
                ),
                detail=detail,
                material=statement,
                qualname=qualname,
                fingerprint=fingerprint,
            )
        self._add_vector_call_rows(function, qualname, constructor_state)
        self._add_vector_fallback_rows(function, qualname, constructor_state)

    def _add_vector_call_rows(
        self,
        function: ast.FunctionDef | ast.AsyncFunctionDef,
        qualname: str,
        constructor_state: str,
    ) -> None:
        has_workload_evidence = constructor_state != "none"
        for call, vector_key, expression in self._generic_vector_calls(function):
            resolution = self._resolve_vector_expression(expression, function)
            call_name = _call_name(call.func) or "call"
            subject = "Python workload" if has_workload_evidence else "Python"
            detail = f"{subject} {vector_key} vector passed to {call_name}"
            if not resolution.resolved:
                detail += " with unresolved dynamic argv"
            if not has_workload_evidence:
                detail += " without visible workload evidence"
            fingerprint = None
            if resolution.evidence:
                fingerprint = _ast_combined_fingerprint(call, *resolution.evidence)
            self._add(
                stable_key=f"call-vector/{vector_key}",
                kind=(
                    "embedded-workload-command"
                    if has_workload_evidence
                    else "unresolved-execution-surface"
                ),
                detail=detail,
                material=call,
                qualname=qualname,
                fingerprint=fingerprint,
            )

    def _add_vector_fallback_rows(
        self,
        function: ast.FunctionDef | ast.AsyncFunctionDef,
        qualname: str,
        constructor_state: str,
    ) -> None:
        has_workload_evidence = constructor_state != "none"
        for node, vector_key in self._unsupported_vector_key_constants(function):
            material = self._nearest_statement(node)
            subject = "Python workload" if has_workload_evidence else "Python"
            detail = f"{subject} {vector_key} vector evidence with unresolved dynamic argv"
            if not has_workload_evidence:
                detail += " without visible workload evidence"
            self._add(
                stable_key=f"fallback/{vector_key}",
                kind=(
                    "embedded-workload-command"
                    if has_workload_evidence
                    else "unresolved-execution-surface"
                ),
                detail=detail,
                material=material,
                qualname=qualname,
            )

    def _unsupported_vector_key_constants(
        self,
        function: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> list[tuple[ast.Constant, str]]:
        unsupported: list[tuple[ast.Constant, str]] = []
        for node in _iter_function_scope_nodes(function):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and node.value in {"command", "args"}
                and not self._dict_value_constant(node)
                and not self._key_definition_constant(node)
                and not self._probe_type_value_constant(node)
                and not self._supported_vector_key_context(node)
            ):
                unsupported.append((node, node.value))
        return unsupported

    def _probe_type_value_constant(self, node: ast.Constant) -> bool:
        parent = self.parents.get(node)
        return isinstance(parent, ast.keyword) and parent.arg == "type"

    def _supported_vector_key_context(self, node: ast.Constant) -> bool:
        parent = self.parents.get(node)
        if isinstance(parent, ast.Dict) and node in parent.keys:
            return True
        if isinstance(parent, ast.Subscript) and parent.slice is node:
            return True
        current: ast.AST = node
        while current in self.parents:
            parent = self.parents[current]
            if isinstance(parent, ast.Call) and any(
                key == node.value for key, _ in _mutation_call_items(parent)
            ):
                return True
            if (
                isinstance(parent, ast.Call)
                and parent.func is current
                and isinstance(current, ast.Attribute)
                and current.attr in {"append", "extend", "insert"}
            ):
                return True
            if isinstance(parent, ast.Assign) and current in parent.targets:
                return True
            if isinstance(parent, ast.AnnAssign | ast.AugAssign) and parent.target is current:
                return True
            current = parent
        return False

    def _nearest_statement(self, node: ast.AST) -> ast.AST:
        current = node
        while current in self.parents:
            parent = self.parents[current]
            if isinstance(parent, ast.stmt):
                return parent
            current = parent
        return node

    def _command_call_target(self, node: ast.Call) -> str | None:
        func = node.func
        if isinstance(func, ast.Name):
            return self.command_from_imports.get(func.id)
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            base = func.value.id
            if base in self.subprocess_names and func.attr in _SUBPROCESS_FUNCS:
                return f"subprocess.{func.attr}"
            if base in self.os_names and func.attr in _OS_EXEC_FUNCS:
                return f"os.{func.attr}"
        return None

    def _add_call(self, node: ast.Call, *, kind: str, detail: str, label: str) -> None:
        qualname = self._qualname()
        material: ast.AST = self.function_stack[-1] if self.function_stack else node
        self._add(
            stable_key=f"call/{kind}/{_slug(label)}",
            kind=kind,
            detail=f"{detail} at line {node.lineno}",
            material=material,
            qualname=qualname,
        )

    def _add(
        self,
        *,
        stable_key: str,
        kind: str,
        detail: str,
        material: ast.AST,
        qualname: str | None = None,
        fingerprint: str | None = None,
    ) -> None:
        owner = qualname or self._qualname()
        base = f"python:{self.module}::{owner}#{stable_key}"
        self.occurrences[base] += 1
        identity = base
        if self.occurrences[base] > 1:
            identity = f"{base}/occurrence-{self.occurrences[base]}"
        self.paths.append(
            ExecutablePath(
                stable_identity=identity,
                executable_kind=kind,
                locator=f"{self.locator_file}:{self.module}::{owner}",
                fingerprint=fingerprint or _ast_fingerprint(material),
                detail=detail,
            )
        )

    def _qualname(self) -> str:
        return ".".join(self.scope) if self.scope else "<module>"

    def _enclosing_contains_string(self, needle: str) -> bool:
        if not self.function_stack:
            return False
        return any(
            isinstance(node, ast.Constant) and node.value == needle
            for node in ast.walk(self.function_stack[-1])
        )


def _dict_items_ast(node: ast.Dict) -> Iterator[tuple[str, ast.expr]]:
    for key, value in zip(node.keys, node.values, strict=False):
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            yield key.value, value


def _mapping_items_ast(node: ast.AST) -> Iterator[tuple[str, ast.expr]]:
    if isinstance(node, ast.Dict):
        yield from _dict_items_ast(node)
    elif isinstance(node, ast.Call):
        terminal = _call_name(node.func).rsplit(".", 1)[-1]
        if terminal == "dict" or terminal.startswith("V1"):
            for keyword in node.keywords:
                if keyword.arg is not None:
                    yield keyword.arg, keyword.value


def _ast_textual_expression(expression: ast.expr) -> bool:
    if isinstance(expression, ast.Constant):
        return isinstance(expression.value, str) and bool(expression.value.strip())
    if isinstance(expression, ast.JoinedStr):
        return bool(expression.values)
    if (
        isinstance(expression, ast.Call)
        and isinstance(expression.func, ast.Attribute)
        and expression.func.attr == "join"
        and isinstance(expression.func.value, ast.Constant)
        and isinstance(expression.func.value.value, str)
        and not expression.keywords
        and len(expression.args) == 1
        and isinstance(expression.args[0], ast.List | ast.Tuple)
    ):
        return bool(expression.args[0].elts) and all(
            _ast_textual_expression(item) for item in expression.args[0].elts
        )
    return (
        isinstance(expression, ast.BinOp)
        and isinstance(expression.op, ast.Add)
        and _ast_textual_expression(expression.left)
        and _ast_textual_expression(expression.right)
    )


def _ast_executable_vector(expression: ast.expr) -> bool:
    if isinstance(expression, ast.List | ast.Tuple):
        return bool(expression.elts) and all(
            _ast_textual_expression(item) for item in expression.elts
        )
    return _ast_textual_expression(expression)


def _possibly_executable_vector(expression: ast.expr) -> bool:
    if isinstance(expression, ast.Constant):
        return isinstance(expression.value, str) and bool(expression.value.strip())
    if isinstance(expression, ast.List | ast.Tuple):
        return bool(expression.elts)
    if isinstance(expression, ast.JoinedStr):
        return bool(expression.values)
    return True


def _callable_without_arguments(function: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    positional = [*function.args.posonlyargs, *function.args.args]
    required_positional = max(0, len(positional) - len(function.args.defaults))
    required_keyword_only = any(default is None for default in function.args.kw_defaults)
    return required_positional == 0 and not required_keyword_only


def _ast_dict_type_command(node: ast.Dict) -> bool:
    return any(
        key == "type" and isinstance(value, ast.Constant) and value.value == "command"
        for key, value in _dict_items_ast(node)
    )


def _function_calls_suffix(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    suffix: str,
) -> bool:
    return any(
        isinstance(node, ast.Call) and _call_name(node.func).endswith(suffix)
        for node in ast.walk(function)
    )


def _function_delegates_to_suffix(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    suffix: str,
) -> bool:
    body = list(function.body)
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        body = body[1:]
    if len(body) != 1 or not isinstance(body[0], ast.Return):
        return False
    value = body[0].value
    return isinstance(value, ast.Call) and _call_name(value.func).endswith(suffix)


def _function_applies_patch_file(function: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    return _function_calls_suffix(function, "safe_load_all") and _function_calls_suffix(
        function, "patch_deployment"
    )


def _returns_shell_like_text(function: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    string_parts: list[str] = []
    returned_names: set[str] = set()
    for node in ast.walk(function):
        if not isinstance(node, ast.Return) or node.value is None:
            continue
        string_parts.extend(_string_literals(node.value))
        for child in ast.walk(node.value):
            if isinstance(child, ast.Name):
                returned_names.add(child.id)

    if not returned_names and not string_parts:
        return False

    for node in ast.walk(function):
        value: ast.expr | None = None
        targets: list[ast.expr] = []
        if isinstance(node, ast.Assign):
            value = node.value
            targets = list(node.targets)
        elif isinstance(node, ast.AnnAssign):
            value = node.value
            targets = [node.target]
        if value is None:
            continue
        if any(isinstance(target, ast.Name) and target.id in returned_names for target in targets):
            string_parts.extend(_string_literals(value))

    combined = "\n".join(string_parts)
    compact = "".join(string_parts)
    shell_split_across_concatenation = "sh" in string_parts and "-c" in compact
    return bool(_SHELL_TEXT_HINT.search(combined)) or shell_split_across_concatenation


def _references_prelude(node: ast.AST) -> bool:
    return any(
        isinstance(child, ast.Name) and child.id == "PROBE_PRELUDE" for child in ast.walk(node)
    )


def _call_name(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        prefix = _call_name(func.value)
        return f"{prefix}.{func.attr}" if prefix else func.attr
    return ""


def _exec_command_label(call: ast.Call) -> str:
    candidates = list(call.args[1:])
    for expression in candidates:
        if isinstance(expression, ast.Constant) and isinstance(expression.value, str):
            return _slug(expression.value, limit=32)
        if isinstance(expression, ast.Name) and expression.id in {
            "command",
            "cmd",
            "script",
        }:
            return expression.id
        if isinstance(expression, ast.BinOp | ast.JoinedStr):
            return "composed-script"
    return "dynamic-command"


def _build_script_label(call: ast.Call) -> str:
    if not call.args:
        return "empty-probes"
    expression = call.args[0]
    if isinstance(expression, ast.Name):
        return expression.id
    if isinstance(expression, ast.List):
        probe_types: list[str] = []
        for item in expression.elts:
            if not isinstance(item, ast.Dict):
                continue
            for key, value in zip(item.keys, item.values, strict=False):
                if (
                    isinstance(key, ast.Constant)
                    and key.value == "type"
                    and isinstance(value, ast.Constant)
                    and isinstance(value.value, str)
                ):
                    probe_types.append(value.value)
        return "-".join(probe_types) if probe_types else "literal-probes"
    if isinstance(expression, ast.Call):
        return _call_name(expression.func).split(".")[-1] or "probe-list-call"
    return type(expression).__name__.lower()


def _has_dry_run_all(call: ast.Call) -> bool:
    return any(
        keyword.arg == "dry_run"
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value == "All"
        for keyword in call.keywords
    )
