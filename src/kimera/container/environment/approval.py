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
import json
import re
from collections.abc import Collection
from datetime import datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import ValidationError

from kimera.domain.approval import (
    ApprovalBindingError,
    ApprovalGrant,
    ApprovalPayload,
    validate_approval_binding,
)
from kimera.domain.environment import AuthenticatedCaller
from kimera.domain.mutation import MutationFamily

_BASE64URL = re.compile(r"^[A-Za-z0-9_-]+$")
_KID = re.compile(r"^[0-9a-f]{64}$")


class ApprovalVerificationError(ValueError):
    """Raised when artifact verification fails closed on one named dimension."""


def verify_approval_artifact(
    artifact_path: Path,
    *,
    trusted_keys: Collection[str],
    profile_digest: str,
    caller: AuthenticatedCaller,
    profile_families: Collection[MutationFamily | str],
    profile_max_operations: int,
    now: datetime,
    consumed_nonces: Collection[str],
) -> ApprovalGrant:
    """Verify one compact EdDSA approval artifact and return its bounded grant."""
    artifact_bytes = _read_artifact(Path(artifact_path))
    artifact_digest = hashlib.sha256(artifact_bytes).hexdigest()
    try:
        compact = artifact_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ApprovalVerificationError("approval compact serialization is malformed") from exc
    if compact != compact.strip():
        raise ApprovalVerificationError("approval compact serialization is malformed")
    segments = compact.split(".")
    if len(segments) != 3:
        raise ApprovalVerificationError("approval compact segment count is invalid")
    encoded_header, encoded_payload, encoded_signature = segments
    header_bytes = _decode_segment(encoded_header)
    payload_bytes = _decode_segment(encoded_payload)
    signature = _decode_segment(encoded_signature)

    header = _strict_json_object(header_bytes, "header")
    if header.get("alg") != "EdDSA":
        raise ApprovalVerificationError("approval algorithm is not EdDSA")
    if set(header) != {"alg", "kid"}:
        raise ApprovalVerificationError("approval header is invalid")
    kid = header["kid"]
    if not isinstance(kid, str) or not _KID.fullmatch(kid):
        raise ApprovalVerificationError("approval key identifier is invalid")
    key_bytes = _select_trusted_key(kid, trusted_keys)
    payload_document = _strict_json_object(payload_bytes, "payload")
    payload = _payload(payload_document)
    _verify_signature(key_bytes, encoded_header, encoded_payload, signature)
    try:
        validate_approval_binding(
            payload=payload,
            profile_digest=profile_digest,
            caller=caller,
            profile_families=profile_families,
            profile_max_operations=profile_max_operations,
            now=now,
            consumed_nonces=consumed_nonces,
        )
    except ApprovalBindingError as exc:
        raise ApprovalVerificationError(str(exc)) from exc
    return ApprovalGrant(
        payload=payload,
        artifact_digest=artifact_digest,
        key_fingerprint=kid,
    )


def _read_artifact(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as exc:
        raise ApprovalVerificationError("approval artifact cannot be read") from exc


def _decode_segment(segment: str) -> bytes:
    if not segment:
        raise ApprovalVerificationError("approval compact segment is empty")
    if len(segment) % 4 == 1 or not _BASE64URL.fullmatch(segment):
        raise ApprovalVerificationError("approval base64url segment is malformed")
    padded = segment + "=" * (-len(segment) % 4)
    try:
        decoded = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise ApprovalVerificationError("approval base64url segment is malformed") from exc
    canonical = base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii")
    if canonical != segment:
        raise ApprovalVerificationError("approval base64url segment is not canonical")
    return decoded


def _object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON constant: {value}")


def _strict_json_object(data: bytes, dimension: str) -> dict[str, Any]:
    try:
        text = data.decode("utf-8")
        document = json.loads(
            text,
            object_pairs_hook=_object_without_duplicates,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ApprovalVerificationError(f"approval {dimension} is not strict JSON") from exc
    if not isinstance(document, dict):
        raise ApprovalVerificationError(f"approval {dimension} is not a JSON object")
    return document


def _payload(document: dict[str, Any]) -> ApprovalPayload:
    try:
        return ApprovalPayload.model_validate(document)
    except ValidationError as exc:
        field = "expires_at"
        errors = exc.errors()
        if errors:
            location = errors[0].get("loc", ())
            if isinstance(location, tuple) and location:
                field = str(location[0])
        raise ApprovalVerificationError(f"approval payload field is invalid: {field}") from exc


def _select_trusted_key(kid: str, trusted_keys: Collection[str]) -> bytes:
    for encoded in trusted_keys:
        try:
            key_bytes = base64.b64decode(encoded.encode("ascii"), validate=True)
        except (ValueError, UnicodeEncodeError) as exc:
            raise ApprovalVerificationError("approval trusted key encoding is invalid") from exc
        if len(key_bytes) != 32:
            raise ApprovalVerificationError("approval trusted key length is invalid")
        if base64.b64encode(key_bytes).decode("ascii") != encoded:
            raise ApprovalVerificationError("approval trusted key encoding is not canonical")
        if hashlib.sha256(key_bytes).hexdigest() == kid:
            return key_bytes
    raise ApprovalVerificationError("approval signing key is not trusted")


def _verify_signature(
    key_bytes: bytes,
    encoded_header: str,
    encoded_payload: str,
    signature: bytes,
) -> None:
    signing_input = f"{encoded_header}.{encoded_payload}".encode("ascii")
    try:
        public_key = Ed25519PublicKey.from_public_bytes(key_bytes)
        public_key.verify(signature, signing_input)
    except (InvalidSignature, ValueError) as exc:
        raise ApprovalVerificationError("approval signature verification failed") from exc
