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
from unittest.mock import MagicMock

import pytest

from kimera.mcp import composition
from tests.environment_guard.approval_support import (
    approval_payload,
    generate_approval_key,
    write_approval_profile,
    write_artifact,
)
from tests.environment_guard.support import NAMESPACE
from tests.environment_guard.test_opt_in_composition import (
    CliProbe,
    _patch_writer_types,
    _write_profile,
)

APPROVAL_ENV = "KIMERA_APPROVAL"


class ApprovalSessionDouble:
    opened: list[dict[str, Any]] = []
    writer = object()
    run_id = "00000000-0000-0000-0000-0000000000aa"

    @classmethod
    def open(cls, profile_path: Path, **kwargs: Any) -> "ApprovalSessionDouble":
        cls.opened.append({"profile_path": profile_path, **kwargs})
        return cls()


@pytest.fixture(autouse=True)
def _clean_approval_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(APPROVAL_ENV, raising=False)
    monkeypatch.delenv(composition.ENVIRONMENT_PROFILE_ENV, raising=False)
    ApprovalSessionDouble.opened.clear()


@pytest.fixture
def approval_session_double(monkeypatch: pytest.MonkeyPatch) -> type[ApprovalSessionDouble]:
    monkeypatch.setattr(
        "kimera.container.environment.session_composition.EnvironmentSession",
        ApprovalSessionDouble,
    )
    return ApprovalSessionDouble


def _approval_files(tmp_path: Path) -> tuple[Path, Path]:
    key = generate_approval_key()
    profile_path = write_approval_profile(tmp_path, [key])
    artifact_path = write_artifact(
        tmp_path / "approval.jws",
        approval_payload(profile_path),
        key,
    )
    return profile_path, artifact_path


def test_cli_approval_option_is_threaded_into_experiment_activation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    doubles = _patch_writer_types(monkeypatch)
    probe = CliProbe(monkeypatch)
    probe.replace_exploit_command(monkeypatch)
    profile_path = _write_profile(tmp_path)
    artifact_path = tmp_path / "approval.jws"
    artifact_path.write_text("inert-under-this-profile", encoding="ascii")

    result = probe.invoke(
        [
            "--namespace",
            NAMESPACE,
            "--environment-profile",
            str(profile_path),
            "--approval",
            str(artifact_path),
            "--non-interactive",
            "exploit",
        ]
    )

    assert result.exit_code == 0, result.output
    session_open = doubles["EnvironmentSession"].instances[0]
    assert session_open.kwargs["approval_path"] == artifact_path


def test_cli_invocation_without_the_approval_option_is_unchanged(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    doubles = _patch_writer_types(monkeypatch)
    probe = CliProbe(monkeypatch)
    probe.replace_exploit_command(monkeypatch)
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
    session_open = doubles["EnvironmentSession"].instances[0]
    assert session_open.kwargs.get("approval_path") is None


def test_mcp_caller_cannot_influence_approval_verification(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    approval_session_double: type[ApprovalSessionDouble],
) -> None:
    profile_path, artifact_path = _approval_files(tmp_path)
    monkeypatch.setenv(composition.ENVIRONMENT_PROFILE_ENV, str(profile_path))
    monkeypatch.setenv(APPROVAL_ENV, str(artifact_path))

    client = composition.resolve_client(
        NAMESPACE,
        "/caller/controlled/kubeconfig",
        client_factory=lambda **kwargs: MagicMock(**kwargs),
    )
    composed = composition.experiment_writer_for_client(client)

    assert composed is not None
    opened = approval_session_double.opened[0]
    assert opened["approval_path"] == artifact_path
    assert opened["kubernetes_client"] is client
    assert "/caller/controlled/kubeconfig" not in str(opened)


def test_mcp_approval_environment_is_reread_per_invocation(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    approval_session_double: type[ApprovalSessionDouble],
) -> None:
    profile_path, first_artifact = _approval_files(tmp_path)
    second_artifact = tmp_path / "second-approval.jws"
    second_artifact.write_text(first_artifact.read_text(encoding="ascii"), encoding="ascii")
    monkeypatch.setenv(composition.ENVIRONMENT_PROFILE_ENV, str(profile_path))

    monkeypatch.setenv(APPROVAL_ENV, str(first_artifact))
    composition.experiment_writer_for_client(MagicMock())
    monkeypatch.setenv(APPROVAL_ENV, str(second_artifact))
    composition.experiment_writer_for_client(MagicMock())

    assert [entry["approval_path"] for entry in approval_session_double.opened] == [
        first_artifact,
        second_artifact,
    ]


def test_unguarded_execution_never_consults_approval(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    probe = CliProbe(monkeypatch)
    probe.replace_exploit_command(monkeypatch)
    unreadable = tmp_path / "artifact-directory"
    unreadable.mkdir()
    monkeypatch.setenv(APPROVAL_ENV, str(unreadable))

    result = probe.invoke(
        [
            "--namespace",
            NAMESPACE,
            "--approval",
            str(unreadable),
            "--non-interactive",
            "exploit",
        ]
    )

    assert result.exit_code == 0, result.output
    assert composition.experiment_writer_for_client(MagicMock()) is None
