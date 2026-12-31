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
import inspect
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from tests.environment_guard.approval_support import (
    ApprovalKey,
    approval_payload,
    artifact_digest,
    generate_approval_key,
    mutated_signature_artifact,
    sign_payload,
    tampered_budget_artifact,
    verification_kwargs,
    write_approval_profile,
    write_artifact,
)
from tests.environment_guard.support import load_contract_module

ARTIFACT_MODULE = "kimera.container.environment.approval"


def _verify(module: Any, artifact_path: Path, profile_path: Path, key: ApprovalKey) -> Any:
    return module.verify_approval_artifact(
        artifact_path,
        **verification_kwargs(profile_path, key),
    )


def test_valid_artifact_parses_offline(tmp_path: Path) -> None:
    module = load_contract_module(ARTIFACT_MODULE)
    key = generate_approval_key()
    profile_path = write_approval_profile(tmp_path, [key])
    payload = approval_payload(profile_path)
    artifact_path = write_artifact(tmp_path / "approval.jws", payload, key)

    grant = _verify(module, artifact_path, profile_path, key)

    assert grant.payload.nonce == payload["nonce"]
    assert grant.payload.profile_digest == payload["profile_digest"]
    assert grant.artifact_digest == artifact_digest(artifact_path)
    assert grant.key_fingerprint == key.fingerprint


def test_nine_digit_fraction_uppercase_z_timestamps_are_accepted(tmp_path: Path) -> None:
    module = load_contract_module(ARTIFACT_MODULE)
    key = generate_approval_key()
    profile_path = write_approval_profile(tmp_path, [key])
    payload = approval_payload(
        profile_path,
        not_before="2026-06-01T11:00:00.123456789Z",
        expires_at="2026-06-01T13:00:00.987654321Z",
    )
    artifact_path = write_artifact(tmp_path / "approval.jws", payload, key)

    grant = _verify(module, artifact_path, profile_path, key)

    assert grant.payload.not_before == datetime(2026, 6, 1, 11, 0, 0, 123456, tzinfo=UTC)
    assert grant.payload.expires_at == datetime(2026, 6, 1, 13, 0, 0, 987654, tzinfo=UTC)


def test_payload_mutation_invalidates_verification(tmp_path: Path) -> None:
    module = load_contract_module(ARTIFACT_MODULE)
    key = generate_approval_key()
    profile_path = write_approval_profile(tmp_path, [key])
    artifact = sign_payload(approval_payload(profile_path), key)
    artifact_path = write_artifact(
        tmp_path / "approval.jws",
        {},
        key,
        artifact=tampered_budget_artifact(artifact),
    )

    with pytest.raises(module.ApprovalVerificationError, match="signature"):
        _verify(module, artifact_path, profile_path, key)


@pytest.mark.parametrize(
    ("defect", "expected"),
    [
        ("unknown payload field", "payload"),
        ("missing nonce", "nonce"),
        ("short nonce", "nonce"),
        ("bad nonce alphabet", "nonce"),
        ("missing profile digest", "profile_digest"),
        ("unknown mutation family", "families"),
        ("caller without strong exact identity", "caller"),
        ("HS256 algorithm confusion", "algorithm"),
        ("RS256 algorithm confusion", "algorithm"),
        ("none algorithm", "algorithm"),
        ("missing signature segment", "segment"),
        ("trailing fourth segment", "segment"),
        ("missing payload segment", "segment"),
        ("malformed base64url", "base64url"),
        ("non-canonical base64url", "base64url"),
        ("trailing whitespace", "compact"),
        ("header jku parameter", "header"),
        ("header x5c parameter", "header"),
        ("expires_at equal to not_before", "expires_at"),
        ("lowercase t separator", "not_before"),
        ("lowercase z timezone", "not_before"),
        ("ten digit fraction", "not_before"),
        ("comma fraction", "not_before"),
        ("offset missing colon", "not_before"),
        ("one digit hour", "not_before"),
        ("offset minute sixty", "not_before"),
        ("leap second", "not_before"),
        ("missing timezone", "not_before"),
        ("unknown key identifier", "key"),
        ("tampered payload byte", "signature"),
        ("mutated signature byte", "signature"),
    ],
)
def test_malformed_artifact_is_rejected_before_admission(
    tmp_path: Path,
    defect: str,
    expected: str,
) -> None:
    module = load_contract_module(ARTIFACT_MODULE)
    key = generate_approval_key()
    profile_path = write_approval_profile(tmp_path, [key])
    payload = approval_payload(profile_path)
    artifact: str | None = None
    trusted_keys: list[str] | None = None

    match defect:
        case "unknown payload field":
            payload["unexpected"] = "example"
        case "missing nonce":
            del payload["nonce"]
        case "short nonce":
            payload["nonce"] = "a" * 21
        case "bad nonce alphabet":
            payload["nonce"] = "a" * 21 + "+"
        case "missing profile digest":
            del payload["profile_digest"]
        case "unknown mutation family":
            payload["families"] = ["mutate_unknown"]
        case "caller without strong exact identity":
            payload["caller"] = {"groups": ["example-operators"]}
        case "HS256 algorithm confusion":
            artifact = sign_payload(payload, key, header={"alg": "HS256", "kid": key.fingerprint})
        case "RS256 algorithm confusion":
            artifact = sign_payload(payload, key, header={"alg": "RS256", "kid": key.fingerprint})
        case "none algorithm":
            artifact = sign_payload(payload, key, header={"alg": "none", "kid": key.fingerprint})
        case "missing signature segment":
            artifact = sign_payload(payload, key).rsplit(".", 1)[0]
        case "trailing fourth segment":
            artifact = sign_payload(payload, key) + ".extra"
        case "missing payload segment":
            header, _payload, signature = sign_payload(payload, key).split(".")
            artifact = f"{header}..{signature}"
        case "malformed base64url":
            artifact = "+" + sign_payload(payload, key)
        case "non-canonical base64url":
            header, _encoded_payload, signature = sign_payload(payload, key).split(".")
            artifact = f"{header}.e31.{signature}"
        case "trailing whitespace":
            artifact = sign_payload(payload, key) + "\n"
        case "header jku parameter":
            artifact = sign_payload(
                payload,
                key,
                header={
                    "alg": "EdDSA",
                    "kid": key.fingerprint,
                    "jku": "https://example.invalid/key.jwks",
                },
            )
        case "header x5c parameter":
            artifact = sign_payload(
                payload,
                key,
                header={"alg": "EdDSA", "kid": key.fingerprint, "x5c": ["example"]},
            )
        case "expires_at equal to not_before":
            payload["expires_at"] = payload["not_before"]
        case "lowercase t separator":
            payload["not_before"] = "2026-06-01t11:00:00Z"
        case "lowercase z timezone":
            payload["not_before"] = "2026-06-01T11:00:00z"
        case "ten digit fraction":
            payload["not_before"] = "2026-06-01T11:00:00.1234567890Z"
        case "comma fraction":
            payload["not_before"] = "2026-06-01T11:00:00,123Z"
        case "offset missing colon":
            payload["not_before"] = "2026-06-01T11:00:00+0100"
        case "one digit hour":
            payload["not_before"] = "2026-06-01T1:00:00Z"
        case "offset minute sixty":
            payload["not_before"] = "2026-06-01T11:00:00+01:60"
        case "leap second":
            payload["not_before"] = "2026-06-01T11:00:60Z"
        case "missing timezone":
            payload["not_before"] = "2026-06-01T11:00:00"
        case "unknown key identifier":
            trusted_keys = [generate_approval_key().public_key_b64]
        case "tampered payload byte":
            artifact = tampered_budget_artifact(sign_payload(payload, key))
        case "mutated signature byte":
            artifact = mutated_signature_artifact(sign_payload(payload, key))
        case _:
            raise AssertionError(f"unhandled defect: {defect}")

    artifact_path = write_artifact(tmp_path / "approval.jws", payload, key, artifact=artifact)
    kwargs = verification_kwargs(profile_path, key)
    if trusted_keys is not None:
        kwargs["trusted_keys"] = trusted_keys

    with pytest.raises(module.ApprovalVerificationError, match=expected):
        module.verify_approval_artifact(artifact_path, **kwargs)


def test_fully_bound_artifact_passes_verification(tmp_path: Path) -> None:
    module = load_contract_module(ARTIFACT_MODULE)
    key = generate_approval_key()
    profile_path = write_approval_profile(tmp_path, [key])
    artifact_path = write_artifact(
        tmp_path / "approval.jws",
        approval_payload(profile_path),
        key,
    )

    grant = _verify(module, artifact_path, profile_path, key)

    assert grant.artifact_digest == hashlib.sha256(artifact_path.read_bytes()).hexdigest()


def test_overlapping_keys_admit_either_signature(tmp_path: Path) -> None:
    module = load_contract_module(ARTIFACT_MODULE)
    first = generate_approval_key()
    second = generate_approval_key()
    profile_path = write_approval_profile(tmp_path, [first, second])
    kwargs = verification_kwargs(profile_path, first)
    kwargs["trusted_keys"] = [first.public_key_b64, second.public_key_b64]

    for index, key in enumerate((first, second)):
        artifact_path = write_artifact(
            tmp_path / f"approval-{index}.jws",
            approval_payload(profile_path, nonce=f"approval-nonce-0000000{index + 3}"),
            key,
        )
        grant = module.verify_approval_artifact(artifact_path, **kwargs)
        assert grant.key_fingerprint == key.fingerprint


def test_no_key_product_is_forced(tmp_path: Path) -> None:
    module = load_contract_module(ARTIFACT_MODULE)
    parameters = inspect.signature(module.verify_approval_artifact).parameters
    assert not any(
        marker in name.lower()
        for name in parameters
        for marker in ("hsm", "kms", "vault", "keyring", "product")
    )
    key = generate_approval_key()
    profile_path = write_approval_profile(tmp_path, [key])
    artifact_path = write_artifact(
        tmp_path / "approval.jws",
        approval_payload(profile_path),
        key,
    )

    grant = _verify(module, artifact_path, profile_path, key)

    assert grant.key_fingerprint == key.fingerprint
