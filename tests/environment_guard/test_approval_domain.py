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
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from kimera.domain.mutation import MutationFamily
from tests.environment_guard.approval_support import (
    APPROVAL_NOW,
    EXPIRES_AT,
    NOT_BEFORE,
    approval_payload,
    authenticated_caller,
    generate_approval_key,
    write_approval_profile,
)
from tests.environment_guard.support import USERNAME, load_contract_module

DOMAIN_MODULE = "kimera.domain.approval"


def _payload_model(module: Any, payload: dict[str, Any]) -> Any:
    return module.ApprovalPayload.model_validate(payload)


def _valid_model(module: Any, profile_path: Path, **overrides: Any) -> Any:
    return _payload_model(module, approval_payload(profile_path, **overrides))


def _binding_kwargs(module: Any, profile_path: Path) -> dict[str, Any]:
    return {
        "profile_digest": hashlib.sha256(profile_path.read_bytes()).hexdigest(),
        "caller": authenticated_caller(),
        "profile_families": set(MutationFamily),
        "profile_max_operations": 10,
        "now": APPROVAL_NOW,
        "consumed_nonces": set(),
    }


def test_strict_payload_contract_accepts_a_complete_document(tmp_path: Path) -> None:
    module = load_contract_module(DOMAIN_MODULE)
    key = generate_approval_key()
    profile_path = write_approval_profile(tmp_path, [key])

    payload = _valid_model(module, profile_path)

    assert payload.version == 1
    assert payload.nonce == "approval-nonce-00000001"
    assert payload.profile_digest == hashlib.sha256(profile_path.read_bytes()).hexdigest()
    assert payload.caller.username == USERNAME
    assert payload.families == frozenset(
        {MutationFamily.MUTATE_DEPLOYMENT, MutationFamily.MUTATE_NETWORK_POLICY}
    )
    assert payload.max_operations == 2
    assert payload.not_before == datetime(2026, 6, 1, 11, 0, tzinfo=UTC)
    assert payload.expires_at == datetime(2026, 6, 1, 13, 0, tzinfo=UTC)
    with pytest.raises(ValidationError):
        payload.max_operations = 3


@pytest.mark.parametrize(
    ("defect", "field"),
    [
        ("unknown_field", "unexpected"),
        ("missing_nonce", "nonce"),
        ("short_nonce", "nonce"),
        ("bad_nonce_alphabet", "nonce"),
        ("long_nonce", "nonce"),
        ("missing_profile_digest", "profile_digest"),
        ("uppercase_profile_digest", "profile_digest"),
        ("unknown_family", "families"),
        ("caller_without_strong_identity", "caller"),
        ("zero_budget", "max_operations"),
        ("string_budget", "max_operations"),
        ("equal_window", "expires_at"),
        ("inverted_window", "expires_at"),
        ("naive_not_before", "not_before"),
        ("naive_expires_at", "expires_at"),
        ("wrong_version", "version"),
    ],
)
def test_strict_payload_contract_rejects_invalid_documents(
    tmp_path: Path, defect: str, field: str
) -> None:
    module = load_contract_module(DOMAIN_MODULE)
    key = generate_approval_key()
    profile_path = write_approval_profile(tmp_path, [key])
    payload = approval_payload(profile_path)

    match defect:
        case "unknown_field":
            payload["unexpected"] = "example"
        case "missing_nonce":
            del payload["nonce"]
        case "short_nonce":
            payload["nonce"] = "a" * 21
        case "bad_nonce_alphabet":
            payload["nonce"] = "a" * 21 + "+"
        case "long_nonce":
            payload["nonce"] = "a" * 129
        case "missing_profile_digest":
            del payload["profile_digest"]
        case "uppercase_profile_digest":
            payload["profile_digest"] = payload["profile_digest"].upper()
        case "unknown_family":
            payload["families"] = ["mutate_deployment", "mutate_unknown"]
        case "caller_without_strong_identity":
            payload["caller"] = {"groups": ["example-operators"]}
        case "zero_budget":
            payload["max_operations"] = 0
        case "string_budget":
            payload["max_operations"] = "2"
        case "equal_window":
            payload["expires_at"] = payload["not_before"]
        case "inverted_window":
            payload["not_before"] = EXPIRES_AT
            payload["expires_at"] = NOT_BEFORE
        case "naive_not_before":
            payload["not_before"] = "2026-06-01T11:00:00"
        case "naive_expires_at":
            payload["expires_at"] = "2026-06-01T13:00:00"
        case "wrong_version":
            payload["version"] = 2
        case _:
            raise AssertionError(f"unhandled defect: {defect}")

    with pytest.raises(ValidationError, match=field):
        _payload_model(module, payload)


def test_equal_scope_is_valid(tmp_path: Path) -> None:
    module = load_contract_module(DOMAIN_MODULE)
    key = generate_approval_key()
    profile_path = write_approval_profile(tmp_path, [key], max_operations=2)
    payload = _valid_model(
        module,
        profile_path,
        families=[family.value for family in MutationFamily],
        max_operations=2,
    )

    module.validate_approval_binding(payload=payload, **_binding_kwargs(module, profile_path))


@pytest.mark.parametrize(
    ("dimension", "expected"),
    [
        ("profile digest", "profile digest"),
        ("caller username predicate", "caller"),
        ("caller exact extra predicate", "caller"),
        ("a family outside the profile ceiling", "family"),
        ("a budget above the profile ceiling", "budget"),
        ("an expired validity window", "expired"),
        ("a not-yet-valid window", "not yet valid"),
        ("a consumed nonce", "nonce"),
    ],
)
def test_binding_mismatch_denies_opening(tmp_path: Path, dimension: str, expected: str) -> None:
    module = load_contract_module(DOMAIN_MODULE)
    key = generate_approval_key()
    families = [family.value for family in MutationFamily if family.value != "mutate_rbac"]
    profile_path = write_approval_profile(
        tmp_path,
        [key],
        families=families,
        max_operations=10,
    )
    overrides: dict[str, Any] = {}
    kwargs = _binding_kwargs(module, profile_path)
    kwargs["profile_families"] = set(families)

    match dimension:
        case "profile digest":
            kwargs["profile_digest"] = "0" * 64
        case "caller username predicate":
            overrides["username"] = "system:serviceaccount:example:other"
        case "caller exact extra predicate":
            overrides["extra_value"] = "example-principal-alt"
        case "a family outside the profile ceiling":
            overrides["families"] = ["mutate_deployment", "mutate_rbac"]
        case "a budget above the profile ceiling":
            overrides["max_operations"] = 11
        case "an expired validity window":
            kwargs["now"] = datetime(2026, 6, 1, 13, 0, tzinfo=UTC)
        case "a not-yet-valid window":
            kwargs["now"] = datetime(2026, 6, 1, 10, 59, 59, tzinfo=UTC)
        case "a consumed nonce":
            kwargs["consumed_nonces"] = {"approval-nonce-00000001"}
        case _:
            raise AssertionError(f"unhandled dimension: {dimension}")

    payload = _valid_model(module, profile_path, **overrides)
    with pytest.raises(module.ApprovalBindingError, match=expected):
        module.validate_approval_binding(payload=payload, **kwargs)


def test_window_boundaries_are_exact(tmp_path: Path) -> None:
    module = load_contract_module(DOMAIN_MODULE)
    key = generate_approval_key()
    profile_path = write_approval_profile(tmp_path, [key])
    payload = _valid_model(module, profile_path)
    kwargs = _binding_kwargs(module, profile_path)

    kwargs["now"] = datetime(2026, 6, 1, 11, 0, tzinfo=UTC)
    module.validate_approval_binding(payload=payload, **kwargs)

    kwargs["now"] = datetime(2026, 6, 1, 13, 0, tzinfo=UTC)
    with pytest.raises(module.ApprovalBindingError, match="expired"):
        module.validate_approval_binding(payload=payload, **kwargs)
