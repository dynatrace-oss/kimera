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

import base64
import hashlib
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from kimera.application.config.environment_profile import (
    ProfileValidationError,
    load_environment_profile,
)
from kimera.domain.mutation import MutationFamily
from tests.environment_guard.approval_support import (
    approval_payload,
    authenticated_caller,
    generate_approval_key,
    write_approval_profile,
    write_plain_profile,
)
from tests.environment_guard.support import load_contract_module, valid_profile_data, write_yaml

DOMAIN_MODULE = "kimera.domain.approval"


def test_valid_approval_section_loads_offline(tmp_path: Path) -> None:
    first = generate_approval_key()
    second = generate_approval_key()
    profile_path = write_approval_profile(tmp_path, [first, second])

    profile = load_environment_profile(profile_path, admission="experiment")

    assert profile.approval is not None
    assert list(profile.approval.trusted_keys) == [
        first.public_key_b64,
        second.public_key_b64,
    ]
    assert profile.digest == hashlib.sha256(profile_path.read_bytes()).hexdigest()


@pytest.mark.parametrize(
    ("defect", "expected_field"),
    [
        ("an unknown field in the section", "approval.unexpected"),
        ("an empty trusted-key set", "approval.trusted_keys"),
        ("a malformed public key", "approval.trusted_keys"),
        ("a duplicate trusted key", "approval.trusted_keys"),
        ("a 64-byte key value in the trusted-key set", "approval.trusted_keys"),
        ("a named private-key field in the approval section", "approval.private_key"),
        ("a named private-key field outside the approval section", "private_key"),
        ("a key file reference instead of an inline key", "approval.trusted_key_file"),
        ("a wrong-typed trusted-keys field", "approval.trusted_keys"),
    ],
)
def test_invalid_approval_section_fails_closed(
    tmp_path: Path,
    defect: str,
    expected_field: str,
) -> None:
    key = generate_approval_key()
    state_dir = tmp_path / "state"
    data = valid_profile_data(state_dir)
    approval: dict[str, Any] = {"trusted_keys": [key.public_key_b64]}

    match defect:
        case "an unknown field in the section":
            approval["unexpected"] = "example"
        case "an empty trusted-key set":
            approval["trusted_keys"] = []
        case "a malformed public key":
            approval["trusted_keys"] = ["not-valid-base64!"]
        case "a duplicate trusted key":
            approval["trusted_keys"] = [key.public_key_b64, key.public_key_b64]
        case "a 64-byte key value in the trusted-key set":
            approval["trusted_keys"] = [base64.b64encode(bytes(range(64))).decode("ascii")]
        case "a named private-key field in the approval section":
            approval["private_key"] = base64.b64encode(bytes(32)).decode("ascii")
        case "a named private-key field outside the approval section":
            data["private_key"] = base64.b64encode(bytes(32)).decode("ascii")
        case "a key file reference instead of an inline key":
            del approval["trusted_keys"]
            approval["trusted_key_file"] = "example-public-key.pem"
        case "a wrong-typed trusted-keys field":
            approval["trusted_keys"] = key.public_key_b64
        case _:
            raise AssertionError(f"unhandled defect: {defect}")

    data["approval"] = approval
    profile_path = write_yaml(tmp_path / "approval-profile.yaml", data)

    with pytest.raises(ProfileValidationError, match=re.escape(expected_field)):
        load_environment_profile(profile_path, admission="experiment")


@pytest.mark.parametrize("value", [None, "trusted_keys", ["trusted_keys"], 1])
def test_wrong_typed_approval_section_fails_closed(tmp_path: Path, value: Any) -> None:
    data = valid_profile_data(tmp_path / "state")
    data["approval"] = value
    profile_path = write_yaml(tmp_path / "approval-profile.yaml", data)

    with pytest.raises(ProfileValidationError, match="approval"):
        load_environment_profile(profile_path, admission="experiment")


def test_key_set_change_is_a_new_authorization_boundary(tmp_path: Path) -> None:
    domain = load_contract_module(DOMAIN_MODULE)
    first = generate_approval_key()
    second = generate_approval_key()
    original_path = write_approval_profile(tmp_path, [first], name="original.yaml")
    replacement_path = write_approval_profile(tmp_path, [second], name="replacement.yaml")
    original = load_environment_profile(original_path, admission="experiment")
    replacement = load_environment_profile(replacement_path, admission="experiment")

    assert original.digest != replacement.digest
    payload = domain.ApprovalPayload.model_validate(approval_payload(original_path))
    with pytest.raises(domain.ApprovalBindingError, match="profile digest"):
        domain.validate_approval_binding(
            payload=payload,
            profile_digest=replacement.digest,
            caller=authenticated_caller(),
            profile_families=set(replacement.mutation_families),
            profile_max_operations=replacement.max_operations,
            now=datetime(2026, 6, 1, 12, tzinfo=UTC),
            consumed_nonces=set(),
        )


def test_profile_without_approval_section_validates_byte_identically(tmp_path: Path) -> None:
    profile_path = write_plain_profile(tmp_path)
    exact_bytes = profile_path.read_bytes()

    profile = load_environment_profile(profile_path, admission="experiment")

    assert profile.approval is None
    assert profile.digest == hashlib.sha256(exact_bytes).hexdigest()
    assert profile.schema_version == 1
    assert profile.max_operations == 10
    assert profile.mutation_families == frozenset(MutationFamily)
