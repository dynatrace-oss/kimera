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

"""Focused MCP environment-composition tests: no network, no cluster, fakes only."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from unittest.mock import MagicMock

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from kimera.container.core.k8s_client import K8sClient
from kimera.mcp import composition, server
from tests.environment_guard.support import NAMESPACE, valid_profile_data, write_yaml

ENV = composition.ENVIRONMENT_PROFILE_ENV


class FakeClient:
    instances: list["FakeClient"] = []

    def __init__(self, namespace: str = "default", **kwargs: Any) -> None:
        self.namespace = namespace
        self.kwargs = kwargs
        type(self).instances.append(self)


FAKE_FACTORY = cast("Callable[..., K8sClient]", FakeClient)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(ENV, raising=False)
    FakeClient.instances.clear()


def write_profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    data = valid_profile_data(state_dir)
    valid_until = datetime.now(UTC) + timedelta(days=1)
    data["valid_until"] = valid_until.isoformat().replace("+00:00", "Z")
    path = write_yaml(tmp_path / "environment.yaml", data)
    monkeypatch.setenv(ENV, str(path))
    return path


class TestResolveClient:
    def test_no_profile_constructs_ambient_client_and_ignores_kubeconfig(self) -> None:
        client = composition.resolve_client(
            "any-namespace", "/caller/controlled", client_factory=FAKE_FACTORY
        )
        assert client.namespace == "any-namespace"
        assert client.kwargs == {}

    def test_profile_selects_credentials_and_never_the_caller_kubeconfig(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        profile_path = write_profile(tmp_path, monkeypatch)
        data = valid_profile_data(tmp_path / "state")
        expected = data["credentials"]["kubeconfig"]

        client = composition.resolve_client(
            NAMESPACE, "/caller/controlled", client_factory=FAKE_FACTORY
        )

        assert client.kwargs == {
            "kubeconfig_path": expected["path"],
            "context": expected["context"],
        }
        assert str(profile_path) not in str(client.kwargs)

    def test_namespace_mismatch_fails_before_client_construction(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        write_profile(tmp_path, monkeypatch)

        with pytest.raises(ToolError):
            composition.resolve_client("other-namespace", None, client_factory=FAKE_FACTORY)

        assert FakeClient.instances == []

    def test_unreadable_or_invalid_profile_fails_closed(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setenv(ENV, str(tmp_path / "missing.yaml"))

        with pytest.raises(ToolError):
            composition.resolve_client(NAMESPACE, None, client_factory=FAKE_FACTORY)

        assert FakeClient.instances == []

    def test_empty_environment_value_means_no_profile(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(ENV, "")
        client = composition.resolve_client("ns", None, client_factory=FAKE_FACTORY)
        assert client.kwargs == {}

    def test_server_get_k8s_delegates_through_the_module_global(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(server, "K8sClient", FakeClient)
        client = server._get_k8s("ns", kubeconfig="/caller/controlled")
        assert isinstance(client, FakeClient)
        assert client.kwargs == {}


class FakeSession:
    opened: list[dict[str, Any]] = []
    writer = object()
    run_id = "00000000-0000-0000-0000-0000000000aa"

    @classmethod
    def open(cls, profile_path: Path, *, kubernetes_client: Any) -> "FakeSession":
        cls.opened.append({"profile_path": profile_path, "client": kubernetes_client})
        return cls()


@pytest.fixture
def fake_session(monkeypatch: pytest.MonkeyPatch) -> type[FakeSession]:
    FakeSession.opened.clear()
    monkeypatch.setattr(
        "kimera.container.environment.session_composition.EnvironmentSession", FakeSession
    )
    return FakeSession


@pytest.fixture
def fake_dry_run_factory(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    def factory(*, profile: Any, kubernetes_client: Any) -> Any:
        calls.append({"profile": profile, "client": kubernetes_client})
        return lambda: object()

    monkeypatch.setattr(
        "kimera.container.environment.runtime_composition.compose_server_dry_run_authorizer",
        factory,
        raising=False,
    )
    return calls


class TestExperimentWriterComposition:
    def test_no_profile_returns_none(self) -> None:
        assert composition.experiment_writer_for_client(MagicMock()) is None

    def test_profile_opens_session_with_the_tool_client(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, fake_session: type[FakeSession]
    ) -> None:
        profile_path = write_profile(tmp_path, monkeypatch)
        k8s = MagicMock()

        composed = composition.experiment_writer_for_client(k8s)

        assert composed is not None
        assert composed.mutation_writer is FakeSession.writer
        assert composed.run_id == FakeSession.run_id
        assert fake_session.opened[0]["client"] is k8s
        assert fake_session.opened[0]["profile_path"] == profile_path

    def test_session_failure_is_a_tool_error(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        write_profile(tmp_path, monkeypatch)

        class FailingSession:
            @classmethod
            def open(cls, *args: Any, **kwargs: Any) -> Any:
                raise RuntimeError("admission denied example")

        monkeypatch.setattr(
            "kimera.container.environment.session_composition.EnvironmentSession",
            FailingSession,
        )

        with pytest.raises(ToolError, match="admission denied example"):
            composition.experiment_writer_for_client(MagicMock())


class TestValidationGuardsComposition:
    def test_no_profile_returns_none_for_every_control_type(self) -> None:
        for control_type in ("admission", "network-policy", "rbac", "all"):
            assert composition.validation_guards_for_client(MagicMock(), control_type) is None

    def test_rbac_composes_nothing(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, fake_session: type[FakeSession]
    ) -> None:
        write_profile(tmp_path, monkeypatch)

        guards = composition.validation_guards_for_client(MagicMock(), "rbac")

        assert guards is not None
        assert guards.mutation_writer is None
        assert guards.run_id is None
        assert guards.server_dry_run_authorizer is None
        assert fake_session.opened == []

    def test_network_policy_composes_writer_without_authorizer(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        fake_session: type[FakeSession],
        fake_dry_run_factory: list[dict[str, Any]],
    ) -> None:
        write_profile(tmp_path, monkeypatch)

        guards = composition.validation_guards_for_client(MagicMock(), "network-policy")

        assert guards is not None
        assert guards.mutation_writer is FakeSession.writer
        assert guards.run_id == FakeSession.run_id
        assert guards.server_dry_run_authorizer is None
        assert fake_dry_run_factory == []

    def test_admission_composes_authorizer_without_opening_a_run(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        fake_session: type[FakeSession],
        fake_dry_run_factory: list[dict[str, Any]],
    ) -> None:
        write_profile(tmp_path, monkeypatch)

        guards = composition.validation_guards_for_client(MagicMock(), "admission")

        assert guards is not None
        assert guards.server_dry_run_authorizer is not None
        assert guards.mutation_writer is None
        assert guards.run_id is None
        assert fake_session.opened == []
        assert len(fake_dry_run_factory) == 1

    def test_all_composes_authorizer_before_writer(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        fake_session: type[FakeSession],
    ) -> None:
        write_profile(tmp_path, monkeypatch)
        order: list[str] = []

        def factory(*, profile: Any, kubernetes_client: Any) -> Any:
            order.append("authorizer")
            return lambda: object()

        monkeypatch.setattr(
            "kimera.container.environment.runtime_composition.compose_server_dry_run_authorizer",
            factory,
            raising=False,
        )

        class OrderedSession(FakeSession):
            @classmethod
            def open(cls, profile_path: Path, *, kubernetes_client: Any) -> "OrderedSession":
                order.append("writer")
                return cls()

        monkeypatch.setattr(
            "kimera.container.environment.session_composition.EnvironmentSession",
            OrderedSession,
        )

        guards = composition.validation_guards_for_client(MagicMock(), "all")

        assert guards is not None
        assert guards.mutation_writer is not None
        assert guards.server_dry_run_authorizer is not None
        assert order == ["authorizer", "writer"]

    def test_missing_authorizer_factory_fails_closed_before_any_write(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        fake_session: type[FakeSession],
    ) -> None:
        write_profile(tmp_path, monkeypatch)
        monkeypatch.delattr(
            "kimera.container.environment.runtime_composition.compose_server_dry_run_authorizer",
            raising=False,
        )

        with pytest.raises(ToolError, match="unavailable"):
            composition.validation_guards_for_client(MagicMock(), "all")

        assert fake_session.opened == []


class TestAttemptTechniqueWiring:
    def _run(
        self,
        monkeypatch: pytest.MonkeyPatch,
        technique_id: str,
        *,
        dry_run: bool,
        composed: object,
    ) -> dict[str, Any]:
        k8s = MagicMock()
        k8s.namespace = "demo"
        monkeypatch.setattr(server, "_get_k8s", lambda *args: k8s)
        execute = MagicMock()
        execute.return_value.model_dump.return_value = {}
        execute.return_value.to_summary.return_value = "summary"
        monkeypatch.setattr(server, "execute_technique", execute)
        monkeypatch.setattr(
            composition,
            "experiment_writer_for_client",
            lambda client: composed,
        )
        server.attempt_technique(technique_id, "demo", dry_run=dry_run)
        return execute

    def test_api_mode_non_dry_run_passes_the_composed_writer(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        writer = object()
        composed = composition.ExperimentWriterComposition(mutation_writer=writer, run_id="r")
        execute = self._run(monkeypatch, "DE2", dry_run=False, composed=composed)
        assert execute.call_args.kwargs["mutation_writer"] is writer

    def test_api_mode_dry_run_composes_nothing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def fail_compose(client: object) -> None:
            raise AssertionError("composition must not run for client-side dry-run")

        monkeypatch.setattr(server, "_get_k8s", lambda *args: MagicMock(namespace="demo"))
        execute = MagicMock()
        execute.return_value.model_dump.return_value = {}
        execute.return_value.to_summary.return_value = "summary"
        monkeypatch.setattr(server, "execute_technique", execute)
        monkeypatch.setattr(composition, "experiment_writer_for_client", fail_compose)

        server.attempt_technique("DE2", "demo", dry_run=True)

        assert execute.call_args.kwargs["mutation_writer"] is None

    def test_exec_mode_non_dry_run_composes_no_experiment_writer(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fail_compose(client: object) -> None:
            raise AssertionError("exec mode must not open an experiment run")

        monkeypatch.setattr(server, "_get_k8s", lambda *args: MagicMock(namespace="demo"))
        execute = MagicMock()
        execute.return_value.model_dump.return_value = {}
        execute.return_value.to_summary.return_value = "summary"
        monkeypatch.setattr(server, "execute_technique", execute)
        monkeypatch.setattr(composition, "experiment_writer_for_client", fail_compose)

        server.attempt_technique("L1", "demo", target_pod="p", dry_run=False)

        assert execute.call_args.kwargs["mutation_writer"] is None

    def test_unguarded_call_passes_none_writer(self, monkeypatch: pytest.MonkeyPatch) -> None:
        execute = self._run(monkeypatch, "DE2", dry_run=False, composed=None)
        assert execute.call_args.kwargs["mutation_writer"] is None


class TestValidateDefenseWiring:
    def _run(
        self,
        monkeypatch: pytest.MonkeyPatch,
        control_type: str,
        guards: object,
    ) -> MagicMock:
        monkeypatch.setattr(server, "_get_k8s", lambda *args: MagicMock(namespace="demo"))
        validate = MagicMock(return_value=[])
        monkeypatch.setattr("kimera.container.validation.engine.validate_controls", validate)
        monkeypatch.setattr(composition, "validation_guards_for_client", lambda *args: guards)
        server.validate_defense("demo", control_type)
        return validate

    def test_unguarded_passes_no_guard_kwargs(self, monkeypatch: pytest.MonkeyPatch) -> None:
        validate = self._run(monkeypatch, "network-policy", None)
        kwargs = validate.call_args.kwargs
        assert "mutation_writer" not in kwargs
        assert "run_id" not in kwargs
        assert "server_dry_run_authorizer" not in kwargs

    def test_guarded_passes_the_composed_seams(self, monkeypatch: pytest.MonkeyPatch) -> None:
        authorizer = lambda: object()  # noqa: E731
        guards = composition.ValidationGuards(
            mutation_writer=object(),
            run_id="run-1",
            server_dry_run_authorizer=authorizer,
        )
        validate = self._run(monkeypatch, "all", guards)
        kwargs = validate.call_args.kwargs
        assert kwargs["mutation_writer"] is guards.mutation_writer
        assert kwargs["run_id"] == "run-1"
        assert kwargs["server_dry_run_authorizer"] is authorizer
