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

import importlib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import click
import pytest
from click.testing import CliRunner
from kubernetes import client, config

from kimera.core import policy
from kimera.domain.models import CommandResult
from tests.environment_guard.support import (
    CLUSTER_UID,
    CONTEXT,
    NAMESPACE,
    NAMESPACE_UID,
    load_contract_module,
    valid_profile_data,
    write_yaml,
)

ENVIRONMENT_PROFILE_ENV = "KIMERA_ENVIRONMENT_PROFILE"
DEFAULT_LOOKING_PROFILE = Path(".kimera") / "environment.yaml"


class FactoryMeta(type):
    def __getattr__(cls, name: str) -> Any:
        if name.startswith("__"):
            raise AttributeError(name)

        def build(*args: Any, **kwargs: Any) -> Any:
            return cls(*args, **kwargs)

        return build


class CompositionDouble(metaclass=FactoryMeta):
    instances: list[Any] = []

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self.args = args
        self.kwargs = kwargs
        type(self).instances.append(self)


class FakeK8sClient:
    instances: list["FakeK8sClient"] = []

    def __init__(
        self,
        namespace: str = "default",
        logger: object = None,
        verbose: bool = False,
        timeouts: object = None,
        **kwargs: Any,
    ) -> None:
        del logger, verbose, timeouts
        self.namespace = namespace
        self.kwargs = kwargs
        type(self).instances.append(self)


class CliProbe:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.cli_module = importlib.import_module("kimera.cli")
        FakeK8sClient.instances.clear()
        monkeypatch.setattr(self.cli_module, "K8sClient", FakeK8sClient)
        monkeypatch.delenv(ENVIRONMENT_PROFILE_ENV, raising=False)

    def replace_exploit_command(self, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
        captured: dict[str, Any] = {}

        @click.command("exploit")
        @click.pass_context
        def probe(ctx: click.Context) -> None:
            captured["obj"] = dict(ctx.obj or {})

        monkeypatch.setitem(self.cli_module.cli.commands, "exploit", probe)
        return captured

    def invoke(self, args: list[str]) -> Any:
        return CliRunner().invoke(self.cli_module.cli, args)


def _composition_double(name: str) -> type[CompositionDouble]:
    double = FactoryMeta(name, (CompositionDouble,), {"instances": []})
    return cast("type[CompositionDouble]", double)


def _patch_writer_types(monkeypatch: pytest.MonkeyPatch) -> dict[str, type[CompositionDouble]]:
    session_module = load_contract_module("kimera.container.environment.session")
    guarded_module = load_contract_module("kimera.container.mutation.guarded_writer")
    legacy_module = load_contract_module("kimera.container.mutation.legacy_writer")
    doubles = {
        "EnvironmentSession": _composition_double("EnvironmentSession"),
        "GuardedMutationWriter": _composition_double("GuardedMutationWriter"),
        "LegacyMutationWriter": _composition_double("LegacyMutationWriter"),
    }
    monkeypatch.setattr(session_module, "EnvironmentSession", doubles["EnvironmentSession"])
    monkeypatch.setattr(guarded_module, "GuardedMutationWriter", doubles["GuardedMutationWriter"])
    monkeypatch.setattr(legacy_module, "LegacyMutationWriter", doubles["LegacyMutationWriter"])
    cli_module = importlib.import_module("kimera.cli")
    for name, double in doubles.items():
        monkeypatch.setattr(cli_module, name, double, raising=False)
    return doubles


def _write_profile(tmp_path: Path) -> Path:
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    data = valid_profile_data(state_dir)
    valid_until = datetime.now(UTC) + timedelta(days=1)
    data["valid_until"] = valid_until.isoformat().replace("+00:00", "Z")
    path = write_yaml(tmp_path / "environment.yaml", data)
    kubeconfig = Path(data["credentials"]["kubeconfig"]["path"])
    kubeconfig.write_text(
        "apiVersion: v1\n"
        f"current-context: {CONTEXT}\n"
        "contexts:\n"
        f"- name: {CONTEXT}\n"
        "  context: {cluster: example-cluster, user: example-user}\n"
        "clusters:\n"
        "- name: example-cluster\n"
        "  cluster: {server: 'https://example.invalid'}\n"
        "users:\n"
        "- name: example-user\n"
        "  user: {}\n",
        encoding="utf-8",
    )
    return path


def test_cli_profile_path_enables_guarded_execution(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    doubles = _patch_writer_types(monkeypatch)
    probe = CliProbe(monkeypatch)
    captured = probe.replace_exploit_command(monkeypatch)
    profile_path = _write_profile(tmp_path)

    result = probe.invoke(
        [
            "--namespace",
            NAMESPACE,
            "--environment-profile",
            str(profile_path),
            "--non-interactive",
            "exploit",
        ]
    )

    assert result.exit_code == 0, result.output
    assert captured["obj"]
    assert FakeK8sClient.instances
    client_kwargs = FakeK8sClient.instances[0].kwargs
    assert client_kwargs.get("kubeconfig_path") == str(tmp_path / "state" / "example-kubeconfig")
    assert client_kwargs.get("context") == CONTEXT
    assert doubles["EnvironmentSession"].instances
    assert doubles["GuardedMutationWriter"].instances
    assert not doubles["LegacyMutationWriter"].instances


def test_no_default_authorization_profile_is_discovered(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    doubles = _patch_writer_types(monkeypatch)
    probe = CliProbe(monkeypatch)
    probe.replace_exploit_command(monkeypatch)
    default_dir = tmp_path / DEFAULT_LOOKING_PROFILE.parent
    default_dir.mkdir(parents=True)
    default_profile = tmp_path / DEFAULT_LOOKING_PROFILE
    default_profile.write_bytes(_write_profile(tmp_path).read_bytes())
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)

    result = probe.invoke(["--namespace", NAMESPACE, "--non-interactive", "exploit"])

    assert result.exit_code == 0, result.output
    assert FakeK8sClient.instances
    client_kwargs = FakeK8sClient.instances[0].kwargs
    assert client_kwargs.get("kubeconfig_path") is None
    assert client_kwargs.get("context") is None
    assert not doubles["EnvironmentSession"].instances
    assert not doubles["GuardedMutationWriter"].instances
    assert doubles["LegacyMutationWriter"].instances


def test_mcp_caller_cannot_choose_the_authorization_boundary(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    server = importlib.import_module("kimera.mcp.server")
    caller_supplied = _write_profile(tmp_path)
    FakeK8sClient.instances.clear()
    monkeypatch.setattr(server, "K8sClient", FakeK8sClient)
    monkeypatch.delenv(ENVIRONMENT_PROFILE_ENV, raising=False)

    try:
        server._get_k8s(NAMESPACE, kubeconfig=str(caller_supplied))
    except (ValueError, server.ToolError):
        assert not FakeK8sClient.instances
    else:
        assert FakeK8sClient.instances
        client_kwargs = FakeK8sClient.instances[0].kwargs
        assert client_kwargs.get("kubeconfig_path") is None
        assert client_kwargs.get("context") is None


def test_guarded_execution_is_additive_to_the_local_mutation_policy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _patch_writer_types(monkeypatch)
    probe = CliProbe(monkeypatch)
    profile_path = _write_profile(tmp_path)
    deny = policy.Decision(False, "example local-policy denial")
    monkeypatch.setattr(
        policy,
        "mutation_decision",
        lambda operation, namespace, mutations: deny,
    )

    result = probe.invoke(
        [
            "--namespace",
            NAMESPACE,
            "--environment-profile",
            str(profile_path),
            "--non-interactive",
            "exploit",
            "privileged-containers",
            "--mode",
            "vulnerable",
            "--service",
            "example-service",
        ]
    )

    assert result.exit_code != 0
    assert "example local-policy denial" in result.output


def test_unguarded_behavior_remains_available(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cli_module = importlib.import_module("kimera.cli")
    monkeypatch.delenv(ENVIRONMENT_PROFILE_ENV, raising=False)
    monkeypatch.chdir(tmp_path)
    load_calls: list[dict[str, Any]] = []
    patch_calls: list[tuple[str, str]] = []

    def fail_incluster() -> None:
        raise config.ConfigException("example no in-cluster config")

    def load_kube_config(*args: Any, **kwargs: Any) -> None:
        del args
        load_calls.append(kwargs)

    def read_deployment(
        self: client.AppsV1Api, name: str, namespace: str, **kwargs: Any
    ) -> client.V1Deployment:
        del self, kwargs
        assert name == "example-service"
        assert namespace == NAMESPACE
        return _deployment()

    def patch_deployment(
        self: client.AppsV1Api, name: str, namespace: str, body: object, **kwargs: Any
    ) -> None:
        del self, body, kwargs
        patch_calls.append((name, namespace))

    monkeypatch.setattr(config, "load_incluster_config", fail_incluster)
    monkeypatch.setattr(config, "load_kube_config", load_kube_config)
    monkeypatch.setattr(client.AppsV1Api, "read_namespaced_deployment", read_deployment)
    monkeypatch.setattr(client.AppsV1Api, "patch_namespaced_deployment", patch_deployment)

    result = CliRunner().invoke(
        cli_module.cli,
        [
            "--namespace",
            NAMESPACE,
            "--non-interactive",
            "vuln-service",
            "example-service",
            "privileged",
        ],
    )

    assert result.exit_code == 0, result.output
    assert patch_calls == [("example-service", NAMESPACE)]
    assert load_calls
    assert all(
        call.get("config_file") is None and call.get("context") is None for call in load_calls
    )


def test_client_side_dry_run_performs_no_guarded_write(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cli_module = importlib.import_module("kimera.cli")
    monkeypatch.delenv(ENVIRONMENT_PROFILE_ENV, raising=False)
    monkeypatch.chdir(tmp_path)
    patch_calls: list[tuple[str, str]] = []

    def read_deployment(
        self: client.AppsV1Api, name: str, namespace: str, **kwargs: Any
    ) -> client.V1Deployment:
        del self, kwargs
        assert name == "example-service"
        assert namespace == NAMESPACE
        return _deployment()

    def patch_deployment(
        self: client.AppsV1Api, name: str, namespace: str, body: object, **kwargs: Any
    ) -> None:
        del self, body, kwargs
        patch_calls.append((name, namespace))

    monkeypatch.setattr(config, "load_incluster_config", lambda: None)
    monkeypatch.setattr(client.AppsV1Api, "read_namespaced_deployment", read_deployment)
    monkeypatch.setattr(client.AppsV1Api, "patch_namespaced_deployment", patch_deployment)

    result = CliRunner().invoke(
        cli_module.cli,
        [
            "--namespace",
            NAMESPACE,
            "--dry-run",
            "--non-interactive",
            "vuln-service",
            "example-service",
            "privileged",
        ],
    )

    assert result.exit_code == 0, result.output
    assert patch_calls == []


def test_rollback_subprocess_uses_the_verified_context(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client_module = importlib.import_module("kimera.container.core.k8s_client")
    kubeconfig = tmp_path / "example-kubeconfig"
    kubeconfig.write_text("apiVersion: v1\n", encoding="utf-8")
    commands: list[list[str]] = []

    def fail_incluster() -> None:
        raise config.ConfigException("example no in-cluster config")

    def fake_run_command(
        cmd: list[str], *, logger: object = None, timeout: int = 0, dry_run: bool = False
    ) -> CommandResult:
        del logger, timeout, dry_run
        commands.append(cmd)
        return CommandResult(command=cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(config, "load_incluster_config", fail_incluster)
    monkeypatch.setattr(config, "load_kube_config", lambda *args, **kwargs: None)
    monkeypatch.setattr(client_module, "run_command", fake_run_command)

    selected = client_module.K8sClient(
        namespace=NAMESPACE,
        kubeconfig_path=str(kubeconfig),
        context=CONTEXT,
    )
    unselected = client_module.K8sClient(namespace=NAMESPACE)
    assert selected.rollback_deployment("example-service") is True
    assert unselected.rollback_deployment("example-service") is True

    selected_command, unselected_command = commands
    assert _option_value(selected_command, "--kubeconfig") == str(kubeconfig)
    assert _option_value(selected_command, "--context") == CONTEXT
    assert "--kubeconfig" not in unselected_command
    assert "--context" not in unselected_command


def test_mutation_of_the_selected_credential_source_fails_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    profile_module = load_contract_module("kimera.application.config.environment_profile")
    preflight = load_contract_module("kimera.container.environment.preflight")
    client_module = importlib.import_module("kimera.container.core.k8s_client")
    profile_path = _write_profile(tmp_path)
    profile = profile_module.load_environment_profile(profile_path, admission="experiment")
    kubeconfig = tmp_path / "state" / "example-kubeconfig"
    original_core = _PreflightCoreApi(CLUSTER_UID, NAMESPACE_UID)
    mutated_core = _PreflightCoreApi(
        "00000000-0000-0000-0000-000000000003",
        NAMESPACE_UID,
    )
    active_core = original_core
    load_calls: list[dict[str, Any]] = []

    def fail_incluster() -> None:
        raise config.ConfigException("example no in-cluster config")

    def load_selected(*args: Any, **kwargs: Any) -> None:
        nonlocal active_core
        config_file = kwargs.get("config_file", args[0] if args else None)
        context = kwargs.get("context", args[1] if len(args) > 1 else None)
        load_calls.append({"config_file": config_file, "context": context})
        content = kubeconfig.read_text(encoding="utf-8")
        active_core = mutated_core if "other.example.invalid" in content else original_core

    def core_factory() -> _PreflightCoreApi:
        return active_core

    monkeypatch.setattr(config, "load_incluster_config", fail_incluster)
    monkeypatch.setattr(config, "load_kube_config", load_selected)
    monkeypatch.setattr(client, "CoreV1Api", core_factory)

    first_client = client_module.K8sClient(
        namespace=NAMESPACE,
        kubeconfig_path=str(kubeconfig),
        context=CONTEXT,
    )
    verifier = preflight.PreflightVerifier(
        profile=profile,
        core_api=first_client.v1,
        authentication_api=object(),
        authorization_api=object(),
    )
    verifier.verify_environment_identity(target_namespace=NAMESPACE, selected_context_exists=True)

    kubeconfig.write_text(
        kubeconfig.read_text(encoding="utf-8").replace(
            "https://example.invalid",
            "https://other.example.invalid",
        ),
        encoding="utf-8",
    )
    second_client = client_module.K8sClient(
        namespace=NAMESPACE,
        kubeconfig_path=str(kubeconfig),
        context=CONTEXT,
    )
    mutated_verifier = preflight.PreflightVerifier(
        profile=profile,
        core_api=second_client.v1,
        authentication_api=object(),
        authorization_api=object(),
    )
    with pytest.raises(preflight.PreflightDenied):
        mutated_verifier.verify_environment_identity(
            target_namespace=NAMESPACE,
            selected_context_exists=True,
        )

    assert load_calls == [
        {"config_file": str(kubeconfig), "context": CONTEXT},
        {"config_file": str(kubeconfig), "context": CONTEXT},
    ]
    assert mutated_core.write_calls == []


def _deployment() -> client.V1Deployment:
    labels = {"app": "example-service"}
    return client.V1Deployment(
        metadata=client.V1ObjectMeta(name="example-service", namespace=NAMESPACE),
        spec=client.V1DeploymentSpec(
            replicas=1,
            selector=client.V1LabelSelector(match_labels=labels),
            template=client.V1PodTemplateSpec(
                metadata=client.V1ObjectMeta(labels=labels),
                spec=client.V1PodSpec(
                    containers=[
                        client.V1Container(
                            name="example",
                            image="busybox:1.36",
                            security_context=client.V1SecurityContext(),
                            resources=client.V1ResourceRequirements(),
                        )
                    ]
                ),
            ),
        ),
        status=client.V1DeploymentStatus(updated_replicas=1, ready_replicas=1),
    )


def _option_value(command: list[str], option: str) -> str | None:
    if option not in command:
        return None
    return command[command.index(option) + 1]


class _PreflightCoreApi:
    def __init__(self, cluster_uid: str, namespace_uid: str) -> None:
        self.namespaces = {
            "kube-system": client.V1Namespace(
                metadata=client.V1ObjectMeta(name="kube-system", uid=cluster_uid)
            ),
            NAMESPACE: client.V1Namespace(
                metadata=client.V1ObjectMeta(name=NAMESPACE, uid=namespace_uid)
            ),
        }
        self.write_calls: list[str] = []

    def read_namespace(self, name: str) -> client.V1Namespace:
        return self.namespaces[name]

    def __getattr__(self, name: str) -> Any:
        if name.startswith(("create_", "delete_", "patch_", "replace_")):

            def record_write(*args: Any, **kwargs: Any) -> None:
                del args, kwargs
                self.write_calls.append(name)

            return record_write
        raise AttributeError(name)
