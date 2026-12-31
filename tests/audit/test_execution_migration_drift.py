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

"""Drift check for the exploit execution migration matrix."""

import json
from pathlib import Path
from typing import Any

import pytest

from tests.audit.execution_lexical_sweep import (
    lexical_agreement_problems,
    sweep_python_source,
    sweep_repository,
    sweep_yaml_source,
)
from tests.audit.execution_migration_checker import (
    EXECUTABLE_KINDS,
    MIGRATION_TARGETS,
    ExecutablePath,
    load_matrix_rows,
    matrix_problems,
    scan_config_tree,
    scan_helm_chart,
    scan_python_source,
    scan_repository,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
MATRIX_PATH = Path(__file__).parent / "execution_migration_matrix.json"
ADJUDICATIONS_PATH = Path(__file__).parent / "execution_lexical_adjudications.json"

SYNTHETIC_PYTHON = """\
def run_probe(k8s, runner, probes):
    script = runner.build_script(probes)
    return k8s.exec_in_pod("pod", script)


def rollback(run_command):
    cmd = ["kubectl", "rollout", "undo", "deployment/x"]
    return run_command(cmd)
"""

SYNTHETIC_TECHNIQUE = """\
id: X1
execution:
  mode: exec
  probes:
    - type: command
      run: id
  api_calls:
    - verb: create
      resource: cronjobs
      body:
        spec:
          jobTemplate:
            spec:
              template:
                spec:
                  containers:
                    - name: persistence
                      command: [sh, -c, echo heartbeat]
success_indicators: [DONE]
"""


def _matrix_row(path: ExecutablePath) -> dict[str, Any]:
    module_qualname = path.locator.split(":", 1)[1]
    module, _, qualname = module_qualname.partition("::")
    return {
        "stable_identity": path.stable_identity,
        "executable_kind": path.executable_kind,
        "security_claim": "Synthetic claim.",
        "inputs": ["synthetic input"],
        "privileges": ["synthetic privilege"],
        "side_effects": ["synthetic side effect"],
        "output_parsing": "Synthetic parsing.",
        "cleanup_behavior": "Synthetic cleanup.",
        "failure_ambiguity": "Synthetic ambiguity.",
        "migration_target": "removal",
        "rationale": "Synthetic rationale.",
        "definition_sha256": path.fingerprint,
        "locator": {"type": "python", "module": module, "qualname": qualname},
    }


class TestExecutionMigrationDrift:
    """Coverage and staleness checks against the real tree."""

    def test_matrix_covers_every_enumerated_execution_path(self) -> None:
        paths = scan_repository(REPO_ROOT)
        rows = load_matrix_rows(MATRIX_PATH)
        problems = matrix_problems(paths, rows)
        assert not problems, "\n".join(problems)

    def test_independent_lexical_sweep_agrees_with_scanner(self) -> None:
        paths = scan_repository(REPO_ROOT)
        hits = sweep_repository(REPO_ROOT)
        problems = lexical_agreement_problems(hits, paths, ADJUDICATIONS_PATH)
        assert not problems, "\n".join(problems)

    def test_matrix_document_is_versioned(self) -> None:
        document = json.loads(MATRIX_PATH.read_text(encoding="utf-8"))
        assert document["version"] == 2
        assert set(document["migration_targets"]) == set(MIGRATION_TARGETS)
        assert set(document["executable_kinds"]) == set(EXECUTABLE_KINDS)
        assert document["coverage_model"]["independent_lexical_sweep"]
        residual_limits = document["coverage_model"]["residual_enumeration_limits"]
        assert residual_limits
        assert any("hit-to-row only" in item for item in residual_limits)
        assert any("Exactly one indirection is followed" in item for item in residual_limits)
        assert any("zero silence" in item for item in residual_limits)
        assert any("global or nonlocal rebinding" in item.lower() for item in residual_limits)
        assert "deploy/helm/kimera/templates/*.yaml" in document["scan_scope"]["yaml_roots"]
        assert document["scan_scope"]["excluded_roots"] == []
        ownership = "\n".join(document["scan_scope"]["ownership_notes"])
        assert "legacy Python scanner or MCP server" in ownership
        assert (
            "The migration sequencing owner owns migration sequencing and deprecation planning"
            in ownership
        )
        helm_rows = [row for row in document["rows"] if "deploy/helm" in row["stable_identity"]]
        assert len(helm_rows) == 2
        assert {row["executable_kind"] for row in helm_rows} == {"deployment-template-argv"}


class TestMigrationCheckerSyntheticInputs:
    """Mechanical enumeration and diff behavior on synthetic inputs."""

    def test_python_scanner_finds_script_exec_and_kubectl_paths(self) -> None:
        paths = scan_python_source(SYNTHETIC_PYTHON, "synthetic.mod", "synthetic.py")
        kinds = {path.executable_kind for path in paths}
        assert kinds == {"dynamic-executable-path", "remote-pod-exec", "kubectl-call"}

    def test_command_aliases_are_detected(self) -> None:
        source = (
            "import os\n"
            "from subprocess import Popen\n"
            "def run():\n"
            "    Popen(['id'])\n"
            "    os.system('id')\n"
        )
        paths = scan_python_source(source, "synthetic.mod", "synthetic.py")
        details = {path.detail.split(" at line")[0] for path in paths}
        assert details == {"direct subprocess.Popen call", "direct os.system call"}

    def test_execution_import_aliases_and_shell_helper_are_detected(self) -> None:
        source = """\
from kimera.container.core.k8s_exec import exec_in_pod as pod_exec
from kimera.container.core.command import run_command as run_local

def helper_shell(host):
    part = "sh" + " -c '"
    return part + "nc " + host + "'"

def use_aliases(k8s, runner, probes):
    make_script = runner.build_script
    script = make_script(probes)
    pod_exec(k8s, "pod", script)
    run_local(["echo", "x"])
"""
        paths = scan_python_source(source, "synthetic.mod", "synthetic.py")
        kinds = [path.executable_kind for path in paths]
        assert kinds.count("dynamic-executable-path") == 2
        assert kinds.count("remote-pod-exec") == 1
        assert kinds.count("local-subprocess") == 1
        assert any(path.detail == "shell constructor helper_shell" for path in paths)

    def test_execution_assignment_aliases_are_detected(self) -> None:
        source = """\
def use_assignment(k8s, runner, probes):
    build = runner.build_script
    pod_exec = k8s.exec_in_pod
    script = build(probes)
    pod_exec("pod", script)
"""
        paths = scan_python_source(source, "synthetic.mod", "synthetic.py")
        assert [path.executable_kind for path in paths] == [
            "dynamic-executable-path",
            "remote-pod-exec",
        ]

    def test_kubectl_argv_resolution_reaches_module_constants_and_helpers(self) -> None:
        module_constant = """\
KUBECTL_ARGV = ["kubectl", "rollout", "undo", "deployment/x"]

def rollback(run_command):
    return run_command(KUBECTL_ARGV)
"""
        helper = """\
def kubectl_args():
    return ["kubectl", "rollout", "undo", "deployment/x"]

def rollback(run_command):
    return run_command(kubectl_args())
"""
        for source in (module_constant, helper):
            paths = scan_python_source(source, "synthetic.mod", "synthetic.py")
            assert [path.executable_kind for path in paths] == ["kubectl-call"]

    def test_shell_constructor_has_independent_fingerprint(self) -> None:
        template = """\
def helper_shell(host):
    part = "sh" + " -c '"
    return part + "{tool} " + host + "'"
"""
        first = scan_python_source(template.format(tool="nc"), "synthetic.mod", "synthetic.py")
        second = scan_python_source(template.format(tool="curl"), "synthetic.mod", "synthetic.py")
        assert [path.executable_kind for path in first] == ["dynamic-executable-path"]
        assert [path.executable_kind for path in second] == ["dynamic-executable-path"]
        assert first[0].stable_identity == second[0].stable_identity
        assert first[0].fingerprint != second[0].fingerprint

    def test_generic_pod_constructor_and_command_vector_are_detected(self) -> None:
        source = """\
def make_workload(namespace):
    return {"kind": "Pod", "spec": {"containers": [{"command": ["sleep", "1"]}]}}
"""
        paths = scan_python_source(source, "synthetic.mod", "synthetic.py")
        assert [path.executable_kind for path in paths] == [
            "probe-pod-manifest",
            "embedded-workload-command",
        ]

    def test_pod_vector_constant_and_helper_indirection_is_detected(self, tmp_path: Path) -> None:
        cases = [
            """\
POD_COMMAND = ["sleep", "1"]
def pod():
    return {"kind": "Pod", "spec": {"containers": [{"command": POD_COMMAND}]}}
""",
            """\
POD_COMMAND = ["sleep", "1"]
def pod():
    return dict(kind="Pod", spec=dict(containers=[dict(command=POD_COMMAND)]))
""",
            """\
def pod():
    pod_command = ["sleep", "1"]
    return {"kind": "Pod", "spec": {"containers": [{"command": pod_command}]}}
""",
            """\
def command():
    return " ".join(["id"])
def pod():
    return {"kind": "Pod", "spec": {"containers": [{"command": command()}]}}
""",
        ]
        missing = tmp_path / "missing.json"
        for source in cases:
            paths = scan_python_source(source, "synthetic.mod", "synthetic.py")
            hits = sweep_python_source(source, "synthetic.py")
            assert [path.executable_kind for path in paths] == [
                "probe-pod-manifest",
                "embedded-workload-command",
            ]
            assert [hit.family for hit in hits] == ["python-workload-vector-reference"]
            assert lexical_agreement_problems(hits, paths, missing) == []

    def test_unresolved_pod_vector_still_produces_constructor_rows(self, tmp_path: Path) -> None:
        cases = [
            """\
def pod(argv):
    return {"kind": "Pod", "spec": {"containers": [{"command": argv}]}}
""",
            """\
def pod(argv):
    return {"kind": "Pod", "spec": {"containers": [{"command": [], "args": argv}]}}
""",
            """\
def pod(configured):
    return {"kind": "Pod", "spec": {"containers": [{"command": configured or ["id"]}]}}
""",
            """\
POD_COMMAND = ["sleep", "1"]
COMMAND_ALIAS = POD_COMMAND
def pod():
    return {"kind": "Pod", "spec": {"containers": [{"command": COMMAND_ALIAS}]}}
""",
            """\
def pod():
    command = ["sleep", "1"]
    command += ["extra"]
    return {"kind": "Pod", "spec": {"containers": [{"command": command}]}}
""",
            """\
def pod():
    command = ["sleep", "1"]
    command, other = ["extra"], ["other"]
    return {"kind": "Pod", "spec": {"containers": [{"command": command}]}}
""",
            """\
COMMAND = ["sleep", "1"]
if enabled:
    COMMAND = ["extra"]
def pod():
    return {"kind": "Pod", "spec": {"containers": [{"command": COMMAND}]}}
""",
            """\
def command(prefix):
    return [prefix]
def pod():
    return {"kind": "Pod", "spec": {"containers": [{"command": command()}]}}
""",
            """\
def command():
    if probe_enabled:
        return ["id"]
    return ["id"]
def pod():
    return {"kind": "Pod", "spec": {"containers": [{"command": command()}]}}
""",
        ]
        missing = tmp_path / "missing.json"
        for source in cases:
            paths = scan_python_source(source, "synthetic.mod", "synthetic.py")
            hits = sweep_python_source(source, "synthetic.py")
            assert [path.executable_kind for path in paths] == [
                "probe-pod-manifest",
                "embedded-workload-command",
            ]
            assert paths[1].detail.endswith("with unresolved dynamic argv")
            assert [hit.family for hit in hits] == ["python-workload-vector-reference"]
            assert lexical_agreement_problems(hits, paths, missing) == []

    def test_constructor_zero_silence_shapes_produce_rows(self, tmp_path: Path) -> None:
        cases = [
            (
                """\
def pod():
    container = {}
    container["command"] = ["sleep", "1"]
    return {"kind": "Pod", "spec": {"containers": [container]}}
""",
                "probe-pod-manifest",
                False,
            ),
            (
                """\
def pod(argv):
    container = {}
    container["command"] = argv
    return {"kind": "Pod", "spec": {"containers": [container]}}
""",
                "probe-pod-manifest",
                True,
            ),
            (
                """\
COMMAND_KEY = "command"

def pod(argv):
    return {"kind": "Pod", "spec": {"containers": [{COMMAND_KEY: argv}]}}
""",
                "probe-pod-manifest",
                True,
            ),
            (
                """\
def pod(argv):
    pod = {}
    pod["kind"] = "Pod"
    container = {}
    container["command"] = argv
    pod["spec"] = {"containers": [container]}
    return pod
""",
                "probe-pod-manifest",
                True,
            ),
            (
                """\
POD_KIND = "Pod"
def pod(argv):
    return {"kind": POD_KIND, "spec": {"containers": [{"command": argv}]}}
""",
                "probe-pod-manifest",
                True,
            ),
            (
                """\
def pod(argv):
    pod_kind = "Pod"
    return {"kind": pod_kind, "spec": {"containers": [{"command": argv}]}}
""",
                "probe-pod-manifest",
                True,
            ),
            (
                """\
POD_KIND = "Pod"
def pod(argv):
    return dict(kind=POD_KIND, spec=dict(containers=[dict(command=argv)]))
""",
                "probe-pod-manifest",
                True,
            ),
            (
                """\
def pod(argv):
    return {"kind": f"Pod", "spec": {"containers": [{"command": argv}]}}
""",
                "probe-pod-manifest",
                True,
            ),
            (
                """\
def pod(argv, kind):
    return {"kind": kind, "spec": {"containers": [{"command": argv}]}}
""",
                "unresolved-execution-surface",
                True,
            ),
            (
                """\
def deployment(argv):
    return {"kind": "Deployment", "spec": {"template": {"spec": {"containers": [{"command": argv}]}}}}
""",
                "workload-constructor",
                True,
            ),
            (
                """\
def pod(argv):
    container = client.V1Container(name="x", command=argv)
    return client.V1Pod(spec=client.V1PodSpec(containers=[container]))
""",
                "probe-pod-manifest",
                True,
            ),
            (
                """\
def pod(argv):
    container = Container(command=argv)
    return {"kind": "Pod", "spec": {"containers": [container]}}
""",
                "probe-pod-manifest",
                True,
            ),
            (
                """\
def pod(argv):
    container = make_container()
    container.command = argv
    return {"kind": "Pod", "spec": {"containers": [container]}}
""",
                "probe-pod-manifest",
                True,
            ),
            (
                """\
def pod(argv):
    container = {}
    container.update(command=argv)
    return {"kind": "Pod", "spec": {"containers": [container]}}
""",
                "probe-pod-manifest",
                True,
            ),
            (
                """\
def pod(argv):
    container = {}
    container.setdefault("command", argv)
    return {"kind": "Pod", "spec": {"containers": [container]}}
""",
                "probe-pod-manifest",
                True,
            ),
            (
                """\
def pod(argv):
    container = {}
    container.update({"command": argv})
    return {"kind": "Pod", "spec": {"containers": [container]}}
""",
                "probe-pod-manifest",
                True,
            ),
            (
                """\
def pod(argv):
    container = {}
    container.update([("command", argv)])
    return {"kind": "Pod", "spec": {"containers": [container]}}
""",
                "probe-pod-manifest",
                True,
            ),
            (
                """\
def pod(argv):
    container = {}
    container.__setitem__("command", argv)
    return {"kind": "Pod", "spec": {"containers": [container]}}
""",
                "probe-pod-manifest",
                True,
            ),
            (
                """\
def pod(argv):
    container = make_container()
    setattr(container, "command", argv)
    return {"kind": "Pod", "spec": {"containers": [container]}}
""",
                "probe-pod-manifest",
                True,
            ),
            (
                """\
def pod(argv):
    container = {}
    container["command"] = []
    container["command"].append(argv)
    return {"kind": "Pod", "spec": {"containers": [container]}}
""",
                "probe-pod-manifest",
                True,
            ),
            (
                """\
def pod(argv):
    container = make_container()
    container.command.extend(argv)
    return {"kind": "Pod", "spec": {"containers": [container]}}
""",
                "probe-pod-manifest",
                True,
            ),
            (
                """\
def pod(argv, other):
    container = {}
    (container["command"], other) = (argv, None)
    return {"kind": "Pod", "spec": {"containers": [container]}}
""",
                "probe-pod-manifest",
                True,
            ),
            (
                """\
def pod(argv):
    container = {}
    container["command"][0] = argv
    return {"kind": "Pod", "spec": {"containers": [container]}}
""",
                "probe-pod-manifest",
                True,
            ),
            (
                """\
def pod(argv):
    return {"kind": "Backdoor", "spec": {"containers": [{"command": argv}]}}
""",
                "unresolved-execution-surface",
                True,
            ),
        ]
        missing = tmp_path / "missing.json"
        for source, constructor_kind, unresolved in cases:
            paths = scan_python_source(source, "synthetic.mod", "synthetic.py")
            hits = sweep_python_source(source, "synthetic.py")
            assert [path.executable_kind for path in paths] == [
                constructor_kind,
                "embedded-workload-command",
            ]
            assert paths[1].detail.endswith("with unresolved dynamic argv") == unresolved
            assert [hit.family for hit in hits] == ["python-workload-vector-reference"]
            assert lexical_agreement_problems(hits, paths, missing) == []

    def test_constructor_visible_key_fallback_fails_closed(self) -> None:
        cases = [
            (
                """def pod(argv):
    mutate(container, "command", argv)
    return {"kind": "Pod", "spec": {"containers": [container]}}
""",
                0,
            ),
            (
                """COMMAND_KEY = "command"
def pod(argv):
    container = {}
    container[COMMAND_KEY] = argv
    return {"kind": "Pod", "spec": {"containers": [container]}}
""",
                1,
            ),
            (
                """COMMAND_KEY = "command"
def pod(argv):
    container = {}
    container.setdefault(COMMAND_KEY, argv)
    return {"kind": "Pod", "spec": {"containers": [container]}}
""",
                1,
            ),
            (
                """COMMAND_KEY = "command"
def pod(argv):
    container = {}
    container.update([(COMMAND_KEY, argv)])
    return {"kind": "Pod", "spec": {"containers": [container]}}
""",
                1,
            ),
        ]
        for source, hit_count in cases:
            paths = scan_python_source(source, "synthetic.mod", "synthetic.py")
            hits = sweep_python_source(source, "synthetic.py")
            assert [path.executable_kind for path in paths] == [
                "probe-pod-manifest",
                "embedded-workload-command",
            ]
            assert "unresolved" in paths[1].detail
            assert len(hits) == hit_count

    def test_cross_helper_vector_shapes_fail_closed(self, tmp_path: Path) -> None:
        cases = [
            (
                """\
def container(argv):
    return {"command": argv}
""",
                ["unresolved-execution-surface"],
                1,
            ),
            (
                """\
def container():
    return {"command": ["sleep"]}
""",
                ["unresolved-execution-surface"],
                1,
            ),
            (
                """\
def container(argv):
    result = {}
    result["command"] = argv
    return result
""",
                ["unresolved-execution-surface"],
                1,
            ),
            (
                """\
def container(argv):
    return client.V1Container(name="x", command=argv)
""",
                ["unresolved-execution-surface", "embedded-workload-command"],
                1,
            ),
            (
                """\
def container(argv):
    return Container(name="x", command=argv)
""",
                ["unresolved-execution-surface"],
                1,
            ),
            (
                """\
def helper(argv):
    return build(command=argv)
""",
                ["unresolved-execution-surface"],
                1,
            ),
            (
                """\
def result(cmd):
    return CommandResult(command=cmd, returncode=0)
""",
                ["unresolved-execution-surface"],
                1,
            ),
        ]
        missing = tmp_path / "missing.json"
        for source, expected_kinds, hit_count in cases:
            paths = scan_python_source(source, "synthetic.mod", "synthetic.py")
            hits = sweep_python_source(source, "synthetic.py")
            assert [path.executable_kind for path in paths] == expected_kinds
            assert len(hits) == hit_count
            assert lexical_agreement_problems(hits, paths, missing) == []

    def test_module_scope_vector_shapes_fail_closed(self) -> None:
        cases = [
            (
                """\
container = {"command": argv}
""",
                "#dict/command",
            ),
            (
                """\
container = {}
container["command"] = argv
""",
                "#mutation/command",
            ),
            (
                """\
result = build(command=argv)
""",
                "#call-vector/command",
            ),
            (
                """\
mutate(container, "command", argv)
""",
                "#fallback/command",
            ),
            (
                """\
class Probe:
    container = {}
    container.command = argv
""",
                "#mutation/command",
            ),
            (
                """\
def outer(argv):
    class Probe:
        container = {}
        container["command"] = argv
""",
                "#mutation/command",
            ),
            (
                """\
def outer(argv):
    class Probe:
        result = Container(command=argv)
""",
                "#call-vector/command",
            ),
        ]
        for source, stable_suffix in cases:
            paths = scan_python_source(source, "synthetic.mod", "synthetic.py")
            assert len(paths) == 1
            assert paths[0].executable_kind == "unresolved-execution-surface"
            assert paths[0].stable_identity.endswith(stable_suffix)

    def test_lambda_vector_shapes_fail_closed(self) -> None:
        cases = [
            (
                """\
def helper(argv):
    return lambda: Container(command=argv)
""",
                "#call-vector/command",
            ),
            (
                """\
def helper(argv, container):
    return lambda: container.command.append(argv)
""",
                "#mutation/command",
            ),
            (
                """\
def helper(argv, container):
    return lambda: mutate(container, "command", argv)
""",
                "#fallback/command",
            ),
        ]
        for source, stable_suffix in cases:
            paths = scan_python_source(source, "synthetic.mod", "synthetic.py")
            assert len(paths) == 1
            assert paths[0].executable_kind == "unresolved-execution-surface"
            assert paths[0].stable_identity.endswith(stable_suffix)

    def test_chained_vector_assignment_produces_one_row_per_target(self, tmp_path: Path) -> None:
        source = """\
def helper(argv):
    first = {}
    second = {}
    first["command"] = second["command"] = argv
"""
        paths = scan_python_source(source, "synthetic.mod", "synthetic.py")
        hits = sweep_python_source(source, "synthetic.py")
        assert [path.executable_kind for path in paths] == [
            "unresolved-execution-surface",
            "unresolved-execution-surface",
        ]
        assert len(hits) == 2
        assert lexical_agreement_problems(hits, paths, tmp_path / "missing.json") == []

    def test_invisible_vector_constructions_have_no_rows(self) -> None:
        sources = [
            """\
def pod():
    return {"kind": "Pod", "spec": {"containers": []}}
""",
            """\
COMMAND_KEY = "command"
""",
            """\
def helper(argv, key):
    container = {}
    container[key] = argv
""",
            """\
def helper(kwargs):
    return build(**kwargs)
""",
            """\
def helper(container):
    value = container["command"]
    del container["command"]
    return value
""",
        ]
        for source in sources:
            assert scan_python_source(source, "synthetic.mod", "synthetic.py") == []

    def test_dynamic_args_make_a_static_command_vector_unresolved(self) -> None:
        source = """\
def pod(argv):
    return {"kind": "Pod", "spec": {"containers": [{"command": ["sleep"], "args": argv}]}}
"""
        paths = scan_python_source(source, "synthetic.mod", "synthetic.py")
        vector = next(path for path in paths if path.executable_kind == "embedded-workload-command")
        assert vector.detail.endswith("with unresolved dynamic argv")

    def test_indirect_pod_vector_fingerprint_includes_resolved_definition(self) -> None:
        template = """\
POD_COMMAND = ["@VALUE@"]
def pod():
    return {"kind": "Pod", "spec": {"containers": [{"command": POD_COMMAND}]}}
"""
        first = scan_python_source(
            template.replace("@VALUE@", "one"), "synthetic.mod", "synthetic.py"
        )
        second = scan_python_source(
            template.replace("@VALUE@", "two"), "synthetic.mod", "synthetic.py"
        )
        first_vector = next(
            path for path in first if path.executable_kind == "embedded-workload-command"
        )
        second_vector = next(
            path for path in second if path.executable_kind == "embedded-workload-command"
        )
        assert first_vector.stable_identity == second_vector.stable_identity
        assert first_vector.fingerprint != second_vector.fingerprint

    def test_writer_probe_creation_is_detected(self) -> None:
        source = """\
def create_probe(writer, manifest):
    return writer.create_guard_infrastructure_object(manifest, purpose="probe")
"""
        paths = scan_python_source(source, "synthetic.mod", "synthetic.py")
        assert [(path.executable_kind, path.detail.split(" at line")[0]) for path in paths] == [
            ("probe-pod-create", "writer-based guard probe object creation")
        ]

    def test_owned_probe_creation_through_helper_is_detected(self) -> None:
        source = """\
def deploy_probe(writer, namespace):
    manifest = build_probe_pod_manifest(namespace)
    return _create_written_probe(writer, manifest)

def _create_written_probe(writer, effect):
    return writer.create_owned_object(effect)
"""
        paths = scan_python_source(source, "synthetic.mod", "synthetic.py")
        assert [(path.executable_kind, path.detail.split(" at line")[0]) for path in paths] == [
            ("probe-pod-create", "writer-based owned probe pod creation")
        ]

    def test_python_command_probe_literal_is_detected(self) -> None:
        source = """\
def probes():
    return [{"type": "command", "run": "id"}]
"""
        paths = scan_python_source(source, "synthetic.mod", "synthetic.py")
        assert [path.executable_kind for path in paths] == [
            "dynamic-executable-path",
            "command-probe",
        ]

    def test_json_patch_array_element_and_append_paths_fail_closed(self, tmp_path: Path) -> None:
        exploits = tmp_path / "config" / "exploits"
        techniques = tmp_path / "config" / "techniques"
        exploits.mkdir(parents=True)
        techniques.mkdir()
        patch_operations = []
        for container_key in ("containers", "initContainers", "ephemeralContainers"):
            patch_operations.extend(
                [
                    (
                        "replace",
                        f"/spec/template/spec/{container_key}/0/command/0",
                        "sh",
                    ),
                    (
                        "add",
                        f"/spec/template/spec/{container_key}/0/command/-",
                        "id",
                    ),
                    (
                        "replace",
                        f"/spec/template/spec/{container_key}/0/args/0",
                        "--serve-malicious",
                    ),
                ]
            )
        patch_yaml = "\n".join(
            f"  - op: {op}\n    path: {path}\n    value: {value}"
            for op, path, value in patch_operations
        )
        (exploits / "array-patch.yaml").write_text(
            f"vulnerable_patch:\n{patch_yaml}\n",
            encoding="utf-8",
        )

        paths = scan_config_tree(tmp_path / "config", tmp_path)
        assert len(paths) == 9
        assert {path.executable_kind for path in paths} == {"embedded-workload-command"}
        assert all("json-patch" in path.stable_identity for path in paths)

        source = (exploits / "array-patch.yaml").read_text(encoding="utf-8")
        hits = sweep_yaml_source(source, "config/exploits/array-patch.yaml")
        assert [hit.family for hit in hits] == ["yaml-json-patch-vector"] * 9
        assert lexical_agreement_problems(hits, paths, tmp_path / "missing.json") == []

    def test_python_json_patch_array_element_paths_fail_closed(self, tmp_path: Path) -> None:
        cases = [
            (
                "dict-literal",
                """\
def patches():
    return [
        {
            "op": "replace",
            "path": "/spec/template/spec/containers/0/command/0",
            "value": "sh",
        }
    ]
""",
            ),
            (
                "dict-constructor",
                """\
def patches():
    return [
        dict(
            op="add",
            path="/spec/template/spec/initContainers/0/command/-",
            value="id",
        )
    ]
""",
            ),
            (
                "args-element",
                """\
def patches():
    return [
        {
            "op": "replace",
            "path": "/spec/template/spec/ephemeralContainers/0/args/0",
            "value": "--serve-malicious",
        }
    ]
""",
            ),
            (
                "module-constant-mutation",
                """\
PATCH_PATH = "/spec/template/spec/containers/0/command/0"

def patches():
    patch = {"op": "replace", "value": "sh"}
    patch["path"] = PATCH_PATH
    return [patch]
""",
            ),
            (
                "indirect-keys",
                """\
OP_KEY = "op"
PATH_KEY = "path"
PATCH_PATH = "/spec/template/spec/containers/0/args/0"

def patches():
    return [{OP_KEY: "replace", PATH_KEY: PATCH_PATH, "value": "--serve-malicious"}]
""",
            ),
            (
                "local-update",
                """\
def patches():
    patch = {"op": "add"}
    vector_path = "/spec/template/spec/initContainers/0/args/-"
    patch.update(path=vector_path)
    return [patch]
""",
            ),
        ]
        missing = tmp_path / "missing.json"
        for name, source in cases:
            paths = scan_python_source(source, "synthetic.mod", "synthetic.py")
            assert any(
                path.executable_kind == "embedded-workload-command"
                and "json-patch-" in path.stable_identity
                for path in paths
            ), name
            hits = sweep_python_source(source, "synthetic.py")
            assert [hit.family for hit in hits] == ["python-json-patch-vector"], name
            assert lexical_agreement_problems(hits, paths, missing) == [], name

    def test_declarative_vector_fields_and_positional_constructors_fail_closed(
        self, tmp_path: Path
    ) -> None:
        cases = [
            (
                "dataclass-positional",
                """\
from dataclasses import dataclass

@dataclass
class Container:
    command: list[str]

def pod():
    container = Container(["sleep", "1"])
    return {"kind": "Pod", "spec": {"containers": [container]}}
""",
                ("field/command", "positional-vector/command"),
            ),
            (
                "dataclass-default-factory",
                """\
from dataclasses import dataclass, field

@dataclass
class Container:
    command: list[str] = field(default_factory=lambda: ["sleep", "1"])

def pod():
    return {"kind": "Pod", "spec": {"containers": [Container()]}}
""",
                ("field/command",),
            ),
            (
                "namedtuple-positional",
                """\
from typing import NamedTuple

class Container(NamedTuple):
    command: list[str]

def pod():
    container = Container(["sleep", "1"])
    return {"kind": "Pod", "spec": {"containers": [container]}}
""",
                ("field/command", "positional-vector/command"),
            ),
            (
                "plain-class-attribute",
                """\
class Container:
    command = ["sleep", "1"]

def pod():
    return {"kind": "Pod", "spec": {"containers": [Container()]}}
""",
                ("field/command",),
            ),
            (
                "positional-command-result",
                """\
def run_command(cmd):
    return CommandResult(cmd, 0, "", "")
""",
                ("positional-vector/command",),
            ),
        ]
        missing = tmp_path / "missing.json"
        for name, source, stable_suffixes in cases:
            paths = scan_python_source(source, "synthetic.mod", "synthetic.py")
            identities = [path.stable_identity for path in paths]
            for stable_suffix in stable_suffixes:
                assert any(identity.endswith(stable_suffix) for identity in identities), name
            hits = sweep_python_source(source, "synthetic.py")
            assert hits, name
            assert lexical_agreement_problems(hits, paths, missing) == [], name

    def test_probe_shape_indirection_and_generic_constructors_fail_closed(
        self, tmp_path: Path
    ) -> None:
        cases = [
            (
                "module-constant",
                """\
COMMAND_TYPE = "command"

def probes():
    return [{"type": COMMAND_TYPE, "run": "id"}]
""",
                "command-probe",
                "#dict/command-probe",
            ),
            (
                "local-constant",
                """\
def probes():
    probe_type = "command"
    return [{"type": probe_type, "run": "id"}]
""",
                "command-probe",
                "#dict/command-probe",
            ),
            (
                "indirect-keys",
                """\
TYPE_KEY = "type"
RUN_KEY = "run"
COMMAND_TYPE = "command"

def probes():
    return [{TYPE_KEY: COMMAND_TYPE, RUN_KEY: "id"}]
""",
                "command-probe",
                "#dict/command-probe",
            ),
            (
                "subscript-mutation",
                """\
def probes():
    probe = {"run": "id"}
    probe["type"] = "command"
    return [probe]
""",
                "command-probe",
                "#mutation/command-probe",
            ),
            (
                "update-mutation",
                """\
def probes():
    probe = {"run": "id"}
    probe.update({"type": "command"})
    return [probe]
""",
                "command-probe",
                "#mutation/command-probe",
            ),
            (
                "dict-constructor-command",
                """\
def probes():
    return [dict(type="command", run="id")]
""",
                "command-probe",
                "#dict/command-probe",
            ),
            (
                "generic-typed-constructor",
                """\
def build_network_probes():
    return [{"type": "port_open", "host": "redis", "port": 6379}]
""",
                "typed-probe-shell-fragment",
                "#dict/typed-probe",
            ),
            (
                "typed-probe-comprehension",
                """\
def build_lateral_probes(targets):
    return [
        {"type": "port_open", "host": host, "port": port}
        for host, port in targets
    ]
""",
                "typed-probe-shell-fragment",
                "#dict/typed-probe",
            ),
            (
                "dict-constructor-typed",
                """\
def probes():
    return [dict(type="port_open", host="redis", port=6379)]
""",
                "typed-probe-shell-fragment",
                "#dict/typed-probe",
            ),
            (
                "unresolved-type",
                """\
def probes(probe_type):
    return [{"type": probe_type, "run": "id"}]
""",
                "unresolved-execution-surface",
                "#dict/unresolved-probe",
            ),
            (
                "empty-mutation-unresolved",
                """\
def probes(probe_type):
    probe = {}
    probe["type"] = probe_type
    probe["run"] = "id"
    return [probe]
""",
                "unresolved-execution-surface",
                "#mutation/unresolved-probe",
            ),
            (
                "empty-mutation-custom",
                """\
def probes():
    probe = {}
    probe["type"] = "future_probe"
    probe["run"] = "id"
    return [probe]
""",
                "typed-probe-shell-fragment",
                "#mutation/typed-probe",
            ),
            (
                "delayed-payload-unresolved",
                """\
def probes(probe_type):
    probe = {"type": probe_type}
    probe["run"] = "id"
    return [probe]
""",
                "unresolved-execution-surface",
                "#dict/unresolved-probe",
            ),
        ]
        missing = tmp_path / "missing.json"
        for name, source, expected_kind, stable_suffix in cases:
            paths = scan_python_source(source, "synthetic.mod", "synthetic.py")
            assert any(path.executable_kind == expected_kind for path in paths), name
            assert any(path.stable_identity.endswith(stable_suffix) for path in paths), name
            hits = sweep_python_source(source, "synthetic.py")
            assert hits, name
            assert lexical_agreement_problems(hits, paths, missing) == [], name

    def test_in_repo_idiom_boundaries_remain_precise(self, tmp_path: Path) -> None:
        exploits = tmp_path / "config" / "exploits"
        techniques = tmp_path / "config" / "techniques"
        exploits.mkdir(parents=True)
        techniques.mkdir()
        (exploits / "non-vector-patch.yaml").write_text(
            """\
vulnerable_patch:
  - op: add
    path: /spec/template/spec/containers/0/securityContext/privileged
    value: true
  - op: add
    path: /spec/template/spec/hostPID
    value: true
""",
            encoding="utf-8",
        )
        assert scan_config_tree(tmp_path / "config", tmp_path) == []

        sources = [
            """\
class TimeoutConfig:
    command: int = 60
""",
            """\
from typing import NamedTuple

class Composition(NamedTuple):
    mode: str
    guarded: bool
""",
            """\
def inventory():
    return {"name": "deployment", "type": "deployment"}
""",
            """\
def probes(probe_type):
    return [{"type": probe_type, "name": "inventory"}]
""",
        ]
        for source in sources:
            assert scan_python_source(source, "synthetic.mod", "synthetic.py") == []

    def test_generated_exploit_patch_channel_is_detected(self) -> None:
        source = """\
def generate():
    yaml_output = "target: {}"
    validate_exploit_yaml(yaml_output)
    return yaml_output

def apply_file(applier, text):
    docs = yaml.safe_load_all(text)
    return applier.k8s.patch_deployment("x", list(docs), False)

def apply_exploit_patches(applier, path, namespace, dry_run):
    return apply_exploit_patch_file(applier, path, namespace, dry_run)

def sink(deployment_dict, patches):
    return jsonpatch.apply_patch(deployment_dict, patches)
"""
        paths = scan_python_source(source, "synthetic.mod", "synthetic.py")
        details = {path.detail.split(" at line")[0] for path in paths}
        assert details == {
            "generated exploit-patch YAML generation and validation",
            "exploit-patch application entry point",
            "file-driven exploit-patch application",
            "dynamic JSON Patch application to a workload object",
        }

    def test_helm_template_argv_is_detected_without_rendering(self, tmp_path: Path) -> None:
        chart = tmp_path / "deploy" / "helm" / "kimera"
        templates = chart / "templates"
        templates.mkdir(parents=True)
        (chart / "values.yaml").write_text(
            "targetNamespace: default\njob:\n  args: [assess, --json]\n",
            encoding="utf-8",
        )
        template = """\
{{- if eq .Values.mode "job" }}
apiVersion: batch/v1
kind: Job
spec:
  template:
    spec:
      containers:
        - name: kimera
          command: ["kimera"]
          args:
            - "-n"
            - {{ .Values.targetNamespace | quote }}
            {{- range .Values.job.args }}
            - {{ . | quote }}
            {{- end }}
          env: []
{{- end }}
"""
        (templates / "job.yaml").write_text(template, encoding="utf-8")

        paths = scan_helm_chart(chart, tmp_path)
        assert len(paths) == 1
        assert paths[0].executable_kind == "deployment-template-argv"
        assert paths[0].detail == "Helm Job embedded argv"
        assert "deploy/helm/kimera/templates/job.yaml" in paths[0].stable_identity
        hits = sweep_yaml_source(template, "deploy/helm/kimera/templates/job.yaml")
        assert [hit.family for hit in hits] == ["yaml-deployment-template-argv"]
        assert lexical_agreement_problems(hits, paths, tmp_path / "missing.json") == []

    def test_config_scanner_finds_json_patch_commands_and_configmap_scripts(
        self, tmp_path: Path
    ) -> None:
        exploits = tmp_path / "config" / "exploits"
        techniques = tmp_path / "config" / "techniques"
        exploits.mkdir(parents=True)
        techniques.mkdir()
        (exploits / "evasion.yaml").write_text(
            """\
vulnerable_patch:
  - op: replace
    path: /spec/template/spec/containers/0/command
    value: ["sh", "-c", "id"]
resource:
  kind: ConfigMap
  data:
    setup.sh: |
      #!/bin/sh
      id
    startup: echo one
    helper.txt: |
      id
      pwd
    custom: |
      python3 -c "print(1)"
    grouping.txt: "(id)"
    negation.txt: "! id"
    unknown.txt: "ID"
    run: echo two
    script: echo three
  binaryData:
    encoded.txt: aWQ=
""",
            encoding="utf-8",
        )

        paths = scan_config_tree(tmp_path / "config", tmp_path)
        assert [path.executable_kind for path in paths] == [
            "embedded-workload-command",
            "embedded-shell-fragment",
            "embedded-shell-fragment",
            "embedded-shell-fragment",
            "embedded-shell-fragment",
            "embedded-shell-fragment",
            "embedded-shell-fragment",
            "unresolved-execution-surface",
            "unresolved-execution-surface",
            "embedded-shell-fragment",
            "embedded-shell-fragment",
        ]
        identities = [path.stable_identity for path in paths]
        assert "vulnerable_patch[0]" in identities[0]
        assert any("resource.data.setup.sh" in identity for identity in identities)
        assert any("resource.data.startup:configmap-startup" in identity for identity in identities)
        assert any(
            "resource.data.helper.txt:configmap-helper.txt" in identity for identity in identities
        )
        assert any("resource.data.custom:configmap-custom" in identity for identity in identities)
        assert any(
            "resource.data.grouping.txt:configmap-grouping.txt" in identity
            for identity in identities
        )
        assert any(
            "resource.data.negation.txt:configmap-negation.txt" in identity
            for identity in identities
        )
        assert any(
            "resource.data.unknown.txt:configmap-unknown.txt" in identity for identity in identities
        )
        assert any(
            "resource.binaryData.encoded.txt:configmap-encoded.txt" in identity
            for identity in identities
        )
        assert any("resource.data.run:run" in identity for identity in identities)
        assert any("resource.data.script:script" in identity for identity in identities)

        source = (exploits / "evasion.yaml").read_text(encoding="utf-8")
        hits = sweep_yaml_source(source, "config/exploits/evasion.yaml")
        families = [hit.family for hit in hits]
        assert families.count("yaml-json-patch-vector") == 1
        assert families.count("yaml-configmap-script") == 6
        assert families.count("yaml-probe-payload-key") == 2
        assert lexical_agreement_problems(hits, paths, tmp_path / "missing.json") == []

    def test_lexical_sweep_requires_row_or_exact_adjudication(self, tmp_path: Path) -> None:
        source = 'def hidden():\n    command = "nc example 80"\n    return command\n'
        hits = sweep_python_source(source, "synthetic.py")
        assert [hit.family for hit in hits] == ["python-shell-literal"]
        missing = tmp_path / "missing.json"
        assert lexical_agreement_problems(hits, [], missing)

        adjudications = tmp_path / "adjudications.json"
        adjudications.write_text(
            json.dumps(
                {
                    "version": 1,
                    "false_positives": [
                        {
                            "file": "synthetic.py",
                            "line": 2,
                            "family": "python-shell-literal",
                            "text": 'command = "nc example 80"',
                            "reason": "synthetic non-executable text",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        assert lexical_agreement_problems(hits, [], adjudications) == []

    def test_lexical_agreement_counts_repeated_primitive_hits(self, tmp_path: Path) -> None:
        source = """\
def probe(k8s, script):
    k8s.exec_in_pod("one", script)
    k8s.exec_in_pod("two", script)
"""
        hits = sweep_python_source(source, "synthetic.py")
        rows = scan_python_source(source, "synthetic.mod", "synthetic.py")
        missing = tmp_path / "missing.json"
        assert lexical_agreement_problems(hits, rows, missing) == []
        problems = lexical_agreement_problems(hits, rows[:1], missing)
        assert len([problem for problem in problems if "UNMATCHED lexical hit" in problem]) == 1

    def test_config_scanner_finds_probe_api_and_embedded_workload_command(
        self, tmp_path: Path
    ) -> None:
        techniques = tmp_path / "config" / "techniques"
        exploits = tmp_path / "config" / "exploits"
        techniques.mkdir(parents=True)
        exploits.mkdir()
        (techniques / "x1.yaml").write_text(SYNTHETIC_TECHNIQUE, encoding="utf-8")

        paths = scan_config_tree(tmp_path / "config", tmp_path)
        kinds = [path.executable_kind for path in paths]
        assert kinds == [
            "command-probe",
            "kubernetes-api-operation",
            "embedded-workload-command",
        ]
        assert "execution.probes[0]" in paths[0].stable_identity
        assert "execution.api_calls[0]" in paths[1].stable_identity
        assert "containers[0].command" in paths[2].stable_identity

    def test_config_scanner_finds_raw_test_script(self, tmp_path: Path) -> None:
        exploits = tmp_path / "config" / "exploits"
        techniques = tmp_path / "config" / "techniques"
        exploits.mkdir(parents=True)
        techniques.mkdir()
        (exploits / "x.yaml").write_text(
            "tests:\n  - name: raw\n    script: |\n      echo raw\n",
            encoding="utf-8",
        )

        paths = scan_config_tree(tmp_path / "config", tmp_path)
        assert [(path.executable_kind, path.locator) for path in paths] == [
            ("embedded-shell-fragment", "config/exploits/x.yaml#tests[0].script")
        ]

    def test_config_scanner_does_not_exempt_registry_files(self, tmp_path: Path) -> None:
        exploits = tmp_path / "config" / "exploits"
        techniques = tmp_path / "config" / "techniques"
        exploits.mkdir(parents=True)
        techniques.mkdir()
        (exploits / "registry.yaml").write_text(
            "tests:\n  - name: raw\n    script: |\n      echo raw\n",
            encoding="utf-8",
        )

        paths = scan_config_tree(tmp_path / "config", tmp_path)
        assert [path.locator for path in paths] == ["config/exploits/registry.yaml#tests[0].script"]

    def test_matrix_diff_flags_unclassified_stale_and_fingerprint_drift(self) -> None:
        paths = scan_python_source(SYNTHETIC_PYTHON, "synthetic.mod", "synthetic.py")
        assert matrix_problems(paths, [])
        rows = [_matrix_row(path) for path in paths]
        assert matrix_problems(paths, rows) == []

        rows[0]["definition_sha256"] = "0" * 64
        problems = matrix_problems(paths, rows)
        assert any("STALE matrix fingerprint" in problem for problem in problems)

        rows[0]["definition_sha256"] = paths[0].fingerprint
        rows[0]["locator"] = {"type": "python", "module": "wrong.module", "qualname": "wrong"}
        problems = matrix_problems(paths, rows)
        assert any("STALE matrix locator" in problem for problem in problems)

        rows = [_matrix_row(path) for path in paths]
        rows.append({**rows[0], "stable_identity": "config:removed.yaml#/execution/probes/0"})
        problems = matrix_problems(paths, rows)
        assert any("STALE matrix row" in problem for problem in problems)

    def test_matrix_diff_rejects_invalid_target(self) -> None:
        paths = scan_python_source(SYNTHETIC_PYTHON, "synthetic.mod", "synthetic.py")
        rows = [_matrix_row(path) for path in paths]
        rows[0]["migration_target"] = "migrate-somehow"
        assert any(
            "unknown migration_target" in problem for problem in matrix_problems(paths, rows)
        )

    def test_matrix_diff_flags_kind_drift(self) -> None:
        paths = scan_python_source(SYNTHETIC_PYTHON, "synthetic.mod", "synthetic.py")
        rows = [_matrix_row(path) for path in paths]
        rows[0]["executable_kind"] = "command-probe"
        assert any("STALE matrix kind" in problem for problem in matrix_problems(paths, rows))

    def test_matrix_diff_flags_duplicate_rows(self) -> None:
        paths = scan_python_source(SYNTHETIC_PYTHON, "synthetic.mod", "synthetic.py")
        rows = [_matrix_row(path) for path in paths]
        rows.append(dict(rows[0]))
        assert any("DUPLICATE matrix row" in problem for problem in matrix_problems(paths, rows))

    def test_matrix_diff_rejects_non_object_row(self) -> None:
        paths = scan_python_source(SYNTHETIC_PYTHON, "synthetic.mod", "synthetic.py")
        rows: list[Any] = [_matrix_row(path) for path in paths]
        rows.append("not-a-row")
        assert any("row must be an object" in problem for problem in matrix_problems(paths, rows))


if __name__ == "__main__":
    pytest.main([__file__, "-q"])
