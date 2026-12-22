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

import hashlib
import socket
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.environment_guard.support import (
    CLUSTER_UID,
    CONTEXT,
    DT_AUTH_ENV,
    EXTRA_KEY,
    EXTRA_VALUE,
    GROUP,
    NAMESPACE,
    NAMESPACE_UID,
    TENANT_ORIGIN,
    USERNAME,
    load_contract_module,
)

PROFILE_MODULE = "kimera.application.config.environment_profile"
CHECKER_MODULE = "tests.policy.synthetic_identifier_checker"
REPO_ROOT = Path(__file__).resolve().parents[2]
EXAMPLE_PROFILE_PATH = REPO_ROOT / "examples" / "environment-profile.yaml"
ENVIRONMENT_GUARD_FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "environment_guard"
PROFILE_FIXTURE_DIR = ENVIRONMENT_GUARD_FIXTURE_DIR / "profile"
CORPUS_PATH = ENVIRONMENT_GUARD_FIXTURE_DIR / "synthetic-identifiers.yaml"
CREDENTIAL_VALUE_KEYS = {
    "api_token",
    "bearer_token",
    "client_secret",
    "kubeconfig_data",
    "password",
    "secret",
    "token",
}


@pytest.fixture(scope="module", autouse=True)
def no_external_io() -> Iterator[None]:
    active = True

    def deny_io(event: str, args: tuple[object, ...]) -> None:
        if not active:
            return
        if event == "socket.__new__" and args[1] == socket.AF_UNIX:
            return
        if event.startswith("socket.") or event in {
            "subprocess.Popen",
            "os.exec",
            "os.posix_spawn",
            "os.fork",
            "os.forkpty",
            "os.system",
        }:
            pytest.fail(f"unexpected external I/O: {event}")

    sys.addaudithook(deny_io)
    try:
        yield
    finally:
        active = False


def _load_yaml(path: Path) -> dict[Any, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _scan_paths(checker: Any, paths: list[Path]) -> list[Any]:
    return list(checker.scan_paths(paths, corpus_path=CORPUS_PATH))


def _key_paths(value: Any, prefix: str = "") -> list[str]:
    if isinstance(value, dict):
        paths: list[str] = []
        for key, child in value.items():
            key_path = f"{prefix}.{key}" if prefix else str(key)
            paths.append(key_path)
            paths.extend(_key_paths(child, key_path))
        return paths
    if isinstance(value, list):
        return [
            child_path
            for index, child in enumerate(value)
            for child_path in _key_paths(child, f"{prefix}.{index}")
        ]
    return []


def _assert_no_credential_value_keys(data: dict[Any, Any]) -> None:
    offending = [
        key_path
        for key_path in _key_paths(data)
        if key_path.rsplit(".", 1)[-1].lower() in CREDENTIAL_VALUE_KEYS
    ]
    assert offending == []


def _assert_synthetic_profile_identifiers(data: dict[Any, Any]) -> None:
    assert data["cluster"]["uid"] == CLUSTER_UID
    assert data["namespace"]["name"] == NAMESPACE
    assert data["namespace"]["uid"] == NAMESPACE_UID
    assert data["credentials"]["kubeconfig"]["context"] == CONTEXT
    assert data["caller"]["username"] == USERNAME
    assert data["caller"]["groups"] == [GROUP]
    assert data["caller"]["extra"] == {EXTRA_KEY: [EXTRA_VALUE]}
    assert data["dynatrace"]["origin"] == TENANT_ORIGIN
    assert data["dynatrace"]["token_env"] == DT_AUTH_ENV


def test_tracked_example_profile_is_synthetic() -> None:
    checker = load_contract_module(CHECKER_MODULE)
    profile_module = load_contract_module(PROFILE_MODULE)
    data = _load_yaml(EXAMPLE_PROFILE_PATH)

    _assert_synthetic_profile_identifiers(data)
    _assert_no_credential_value_keys(data)
    loaded = profile_module.load_environment_profile(
        EXAMPLE_PROFILE_PATH,
        admission="experiment",
    )
    assert loaded.digest == hashlib.sha256(EXAMPLE_PROFILE_PATH.read_bytes()).hexdigest()
    assert _scan_paths(checker, [EXAMPLE_PROFILE_PATH]) == []


def test_validation_fixtures_are_synthetic() -> None:
    checker = load_contract_module(CHECKER_MODULE)
    profile_fixture_paths = sorted(PROFILE_FIXTURE_DIR.glob("*.yaml"))
    fixture_paths = sorted(
        path for path in ENVIRONMENT_GUARD_FIXTURE_DIR.rglob("*") if path.is_file()
    )
    assert profile_fixture_paths
    assert fixture_paths

    for fixture_path in profile_fixture_paths:
        data = _load_yaml(fixture_path)
        _assert_synthetic_profile_identifiers(data)
        _assert_no_credential_value_keys(data)

    assert _scan_paths(checker, fixture_paths) == []


def test_non_corpus_identifier_fails_the_mechanical_check(tmp_path: Path) -> None:
    checker = load_contract_module(CHECKER_MODULE)
    offending_path = tmp_path / "tracked-environment-note.yaml"
    offending_path.write_text(
        "dynatrace:\n  origin: https://non-corpus-tenant.example\n",
        encoding="utf-8",
    )

    findings = _scan_paths(checker, [offending_path])

    assert findings
    assert any(str(offending_path) in str(finding) for finding in findings)
