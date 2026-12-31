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
import re
import socket
import sys
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest

from tests.environment_guard.support import (
    CLUSTER_UID,
    DT_AUTH_ENV,
    NAMESPACE,
    NAMESPACE_UID,
    USERNAME,
    load_contract_module,
    valid_profile_data,
    write_valid_profile,
    write_yaml,
)

PROFILE_MODULE = "kimera.application.config.environment_profile"
DUPLICATE_KEY_FIXTURE = (
    Path(__file__).resolve().parents[1]
    / "fixtures"
    / "environment_guard"
    / "profile"
    / "duplicate-key.yaml"
)
EXPIRED_TIMESTAMP = "2020-01-01T00:00:00Z"
PLACEHOLDER_CREDENTIAL_VALUE = "example-credential"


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


def _load_profile(
    module: Any,
    path: Path,
    *,
    admission: str = "experiment",
    lock_profile_digest: str | None = None,
) -> Any:
    kwargs: dict[str, Any] = {"admission": admission}
    if lock_profile_digest is not None:
        kwargs["lock_profile_digest"] = lock_profile_digest
    return module.load_environment_profile(path, **kwargs)


def _valid_profile_data(state_dir: Path) -> dict[str, Any]:
    data = valid_profile_data(state_dir)
    valid_until = datetime.now(UTC) + timedelta(days=1)
    data["valid_until"] = valid_until.isoformat().replace("+00:00", "Z")
    return data


def _measurements(data: dict[str, Any]) -> list[dict[str, Any]]:
    return cast(list[dict[str, Any]], data["measurement_matrix"]["measurements"])


def _remove_category(data: dict[str, Any], category: str) -> None:
    data["measurement_matrix"]["measurements"] = [
        measurement for measurement in _measurements(data) if measurement["category"] != category
    ]


def test_valid_profile_loads_without_contacting_a_cluster(tmp_path: Path) -> None:
    module = load_contract_module(PROFILE_MODULE)
    state_dir = tmp_path / "state"
    profile_path = write_valid_profile(tmp_path / "environment-profile.yaml", state_dir)
    write_yaml(profile_path, _valid_profile_data(state_dir))
    profile_bytes = profile_path.read_bytes()

    profile = _load_profile(module, profile_path)

    assert profile.digest == hashlib.sha256(profile_bytes).hexdigest()
    assert profile.schema_version == 1
    assert profile.cluster.uid == CLUSTER_UID
    assert profile.namespace.name == NAMESPACE
    assert profile.namespace.uid == NAMESPACE_UID
    assert profile.caller.username == USERNAME
    assert profile.state_dir == state_dir.resolve()


@pytest.mark.parametrize(
    ("defect", "expected_field"),
    [
        ("an unknown top-level field", "unexpected"),
        ("a missing cluster UID", "cluster.uid"),
        ("an expired valid_until timestamp under experiment admission", "valid_until"),
        ("a wildcard caller predicate", "caller.username"),
        ("caller groups without a strong exact identity field", "caller"),
        ("a credential-value field in the profile", "dynatrace.token"),
        ("a malformed token environment-variable name", "dynatrace.token_env"),
        ("kubeconfig mode without an explicit context", "credentials.kubeconfig.context"),
        ("both kubeconfig and in_cluster modes present", "credentials"),
        ("a zero operation budget", "max_operations"),
        ("a missing baseline measurement category", "measurement_matrix"),
        ("a non-HTTPS Dynatrace origin", "dynatrace.origin"),
        ("a relative state directory path", "state_dir"),
        ("duplicate YAML keys", "schema_version"),
        ("a wrong-typed operation budget", "max_operations"),
    ],
)
def test_invalid_profile_fails_closed_before_api_access(
    tmp_path: Path,
    defect: str,
    expected_field: str,
) -> None:
    module = load_contract_module(PROFILE_MODULE)
    state_dir = tmp_path / "state"
    data = _valid_profile_data(state_dir)

    match defect:
        case "an unknown top-level field":
            data["unexpected"] = "example"
        case "a missing cluster UID":
            del data["cluster"]["uid"]
        case "an expired valid_until timestamp under experiment admission":
            data["valid_until"] = EXPIRED_TIMESTAMP
        case "a wildcard caller predicate":
            data["caller"]["username"] = "*"
        case "caller groups without a strong exact identity field":
            del data["caller"]["username"]
            del data["caller"]["extra"]
        case "a credential-value field in the profile":
            data["dynatrace"]["token"] = PLACEHOLDER_CREDENTIAL_VALUE
        case "a malformed token environment-variable name":
            data["dynatrace"]["token_env"] = DT_AUTH_ENV.replace("_", "-")
        case "kubeconfig mode without an explicit context":
            del data["credentials"]["kubeconfig"]["context"]
        case "both kubeconfig and in_cluster modes present":
            data["credentials"]["in_cluster"] = {}
        case "a zero operation budget":
            data["max_operations"] = 0
        case "a missing baseline measurement category":
            _remove_category(data, "cloud_metadata")
        case "a non-HTTPS Dynatrace origin":
            data["dynatrace"]["origin"] = "http://example.invalid"
        case "a relative state directory path":
            data["state_dir"] = "relative/example-state"
        case "duplicate YAML keys":
            pass
        case "a wrong-typed operation budget":
            data["max_operations"] = "10"
        case _:
            raise AssertionError(f"unhandled defect: {defect}")

    if defect == "duplicate YAML keys":
        profile_path = DUPLICATE_KEY_FIXTURE
    else:
        profile_path = write_yaml(tmp_path / "environment-profile.yaml", data)

    with pytest.raises(module.ProfileValidationError, match=re.escape(expected_field)):
        _load_profile(module, profile_path)


def test_expired_profile_loads_under_recovery_admission(tmp_path: Path) -> None:
    module = load_contract_module(PROFILE_MODULE)
    state_dir = tmp_path / "state"
    data = _valid_profile_data(state_dir)
    data["valid_until"] = EXPIRED_TIMESTAMP
    profile_path = write_yaml(tmp_path / "expired-profile.yaml", data)
    digest = hashlib.sha256(profile_path.read_bytes()).hexdigest()

    profile = _load_profile(
        module,
        profile_path,
        admission="recovery",
        lock_profile_digest=digest,
    )

    assert profile.digest == digest
    assert profile.cluster.uid == CLUSTER_UID

    with pytest.raises(module.ProfileValidationError, match="digest"):
        _load_profile(module, profile_path, admission="recovery")

    reformatted_path = tmp_path / "reformatted-profile.yaml"
    reformatted_path.write_text(
        profile_path.read_text(encoding="utf-8") + "\n# byte-level change\n",
        encoding="utf-8",
    )
    with pytest.raises(module.ProfileValidationError, match="digest"):
        _load_profile(
            module,
            reformatted_path,
            admission="recovery",
            lock_profile_digest=digest,
        )

    invalid_data = _valid_profile_data(state_dir)
    invalid_data["valid_until"] = EXPIRED_TIMESTAMP
    del invalid_data["caller"]["username"]
    del invalid_data["caller"]["extra"]
    invalid_path = write_yaml(tmp_path / "expired-invalid-caller.yaml", invalid_data)
    invalid_digest = hashlib.sha256(invalid_path.read_bytes()).hexdigest()
    with pytest.raises(module.ProfileValidationError, match="caller"):
        _load_profile(
            module,
            invalid_path,
            admission="recovery",
            lock_profile_digest=invalid_digest,
        )


@pytest.mark.parametrize(
    "category",
    [
        pytest.param("application", id="application"),
        pytest.param("cloud_metadata", id="cloud metadata negative control"),
        pytest.param("kubernetes_api", id="Kubernetes API negative control"),
        pytest.param("cross_namespace", id="cross-namespace negative control"),
    ],
)
def test_matrix_requires_all_control_categories(
    tmp_path: Path,
    category: str,
) -> None:
    module = load_contract_module(PROFILE_MODULE)
    data = _valid_profile_data(tmp_path / "state")
    _remove_category(data, category)
    profile_path = write_yaml(tmp_path / "environment-profile.yaml", data)

    with pytest.raises(module.ProfileValidationError, match="measurement_matrix"):
        _load_profile(module, profile_path)


@pytest.mark.parametrize(
    "defect",
    [
        "duplicate measurement names",
        "a zero timeout",
        "a port outside 1-65535",
        "an empty destination",
        "an HTTP measurement without a leading-slash path",
        "a negative retry count",
        "a negative-control measurement with operator execution point",
        "an unknown measurement category",
        "an unsupported protocol",
        "a missing measurement name",
    ],
)
def test_matrix_schema_is_strict(tmp_path: Path, defect: str) -> None:
    module = load_contract_module(PROFILE_MODULE)
    data = _valid_profile_data(tmp_path / "state")
    measurements = _measurements(data)

    match defect:
        case "duplicate measurement names":
            measurements[1]["name"] = measurements[0]["name"]
        case "a zero timeout":
            measurements[0]["timeout_seconds"] = 0
        case "a port outside 1-65535":
            measurements[0]["port"] = 65536
        case "an empty destination":
            measurements[0]["destination"] = ""
        case "an HTTP measurement without a leading-slash path":
            measurements[0]["path"] = "healthz"
        case "a negative retry count":
            measurements[0]["retries"] = -1
        case "a negative-control measurement with operator execution point":
            measurements[1]["execution_point"] = "operator"
        case "an unknown measurement category":
            measurements[0]["category"] = "example_category"
        case "an unsupported protocol":
            measurements[1]["protocol"] = "udp"
        case "a missing measurement name":
            del measurements[0]["name"]
        case _:
            raise AssertionError(f"unhandled defect: {defect}")

    profile_path = write_yaml(tmp_path / "environment-profile.yaml", data)
    with pytest.raises(module.ProfileValidationError, match="measurement_matrix"):
        _load_profile(module, profile_path)
