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
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StrictStr,
    ValidationError,
    field_validator,
)
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

from kimera.domain.baseline import MeasurementMatrix
from kimera.domain.environment import CallerPredicates, CredentialSelection
from kimera.domain.mutation import MutationFamily

_RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$")
_TOKEN_ENV = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_TOP_LEVEL_FIELDS = frozenset(
    {
        "schema_version",
        "valid_until",
        "cluster",
        "namespace",
        "credentials",
        "caller",
        "mutation_families",
        "max_operations",
        "run_deadline_seconds",
        "convergence_deadline_seconds",
        "dynatrace",
        "state_dir",
        "measurement_matrix",
        "approval",
    }
)


class ProfileValidationError(ValueError):
    """Strict profile validation failure with a dotted field path."""

    def __init__(self, field_path: str, message: str) -> None:
        """Store the dotted field path and format it into the exception message."""
        self.field_path = field_path
        super().__init__(f"{field_path}: {message}")


def _text(value: str) -> str:
    if not value.strip() or "\0" in value:
        raise ValueError("expected nonblank text without a null character")
    return value


def _rfc3339(value: object) -> datetime:
    if isinstance(value, str):
        if not _RFC3339.fullmatch(value):
            raise ValueError("expected an RFC 3339 timestamp with an explicit timezone")
        candidate = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
        try:
            parsed = datetime.fromisoformat(candidate)
        except ValueError as exc:
            raise ValueError("expected a valid RFC 3339 timestamp") from exc
    elif isinstance(value, datetime):
        parsed = value
    else:
        raise ValueError("expected an RFC 3339 timestamp")
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("timestamp requires an explicit timezone")
    return parsed.astimezone(UTC)


_Text = Annotated[StrictStr, AfterValidator(_text)]
_Timestamp = Annotated[datetime, BeforeValidator(_rfc3339)]
_PositiveInt = Annotated[int, Field(gt=0, strict=True)]


class _Record(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class _ClusterIdentity(_Record):
    uid: _Text


class _NamespaceIdentity(_Record):
    name: _Text
    uid: _Text


class _DynatraceProfile(_Record):
    origin: _Text
    token_env: _Text
    max_entity_age_seconds: _PositiveInt

    @field_validator("origin")
    @classmethod
    def _validate_origin(cls, value: str) -> str:
        origin = urlsplit(value)
        if origin.scheme != "https" or not origin.netloc:
            raise ValueError("dynatrace origin must use HTTPS")
        if origin.username or origin.password or origin.query or origin.fragment:
            raise ValueError("dynatrace origin must not contain credentials, query, or fragment")
        if origin.path not in ("", "/"):
            raise ValueError("dynatrace origin must be an origin, not an API path")
        return value

    @field_validator("token_env")
    @classmethod
    def _validate_token_env(cls, value: str) -> str:
        if not _TOKEN_ENV.fullmatch(value):
            raise ValueError("token_env must be a valid environment-variable identifier")
        return value


class ApprovalProfile(_Record):
    """Inline trusted Ed25519 public keys for signed experiment approval."""

    trusted_keys: Annotated[tuple[StrictStr, ...], Field(min_length=1)]

    @field_validator("trusted_keys")
    @classmethod
    def _validate_trusted_keys(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        decoded_keys: list[bytes] = []
        for encoded in values:
            try:
                decoded = base64.b64decode(encoded.encode("ascii"), validate=True)
            except (ValueError, UnicodeEncodeError) as exc:
                raise ValueError("trusted key must use standard base64") from exc
            if len(decoded) != 32:
                raise ValueError("trusted key must be the raw 32-byte public key")
            if base64.b64encode(decoded).decode("ascii") != encoded:
                raise ValueError("trusted key must use canonical standard base64")
            decoded_keys.append(decoded)
        if len(set(decoded_keys)) != len(decoded_keys):
            raise ValueError("trusted keys must not contain duplicates")
        return values


class EnvironmentProfile(_Record):
    """Validated authorization profile plus the digest of its exact source bytes."""

    schema_version: Literal[1]
    valid_until: _Timestamp
    cluster: _ClusterIdentity
    namespace: _NamespaceIdentity
    credentials: CredentialSelection
    caller: CallerPredicates
    mutation_families: frozenset[MutationFamily]
    max_operations: _PositiveInt
    run_deadline_seconds: _PositiveInt
    convergence_deadline_seconds: _PositiveInt
    dynatrace: _DynatraceProfile
    state_dir: Path
    measurement_matrix: MeasurementMatrix
    approval: ApprovalProfile | None = None
    digest: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]

    @field_validator("state_dir")
    @classmethod
    def _canonical_state_dir(cls, value: Path) -> Path:
        if not value.is_absolute():
            raise ValueError("state_dir must be an absolute path before canonicalization")
        try:
            return value.resolve(strict=False)
        except (OSError, RuntimeError) as exc:
            raise ValueError("state_dir cannot be canonicalized") from exc


def _reject_duplicate_keys(node: object, path: str = "") -> None:
    if isinstance(node, MappingNode):
        seen: set[str] = set()
        for key_node, value_node in node.value:
            key = key_node.value if isinstance(key_node, ScalarNode) else "<complex-key>"
            child_path = f"{path}.{key}" if path else str(key)
            if key == "<<":
                raise ProfileValidationError(child_path, "YAML merge keys are not permitted")
            if key in seen:
                raise ProfileValidationError(child_path, "duplicate YAML key")
            seen.add(key)
            _reject_duplicate_keys(value_node, child_path)
    elif isinstance(node, SequenceNode):
        for index, child in enumerate(node.value):
            _reject_duplicate_keys(child, f"{path}.{index}" if path else str(index))


def _enforce_valid_until_scalar(root: object) -> None:
    if not isinstance(root, MappingNode):
        return
    for key_node, value_node in root.value:
        if isinstance(key_node, ScalarNode) and key_node.value == "valid_until":
            value = value_node.value if isinstance(value_node, ScalarNode) else ""
            if not _RFC3339.fullmatch(value):
                raise ProfileValidationError(
                    "valid_until", "expected an RFC 3339 timestamp with an explicit timezone"
                )


def _parse_yaml(raw_text: str) -> dict[str, Any]:
    try:
        root = yaml.compose(raw_text, Loader=yaml.SafeLoader)
    except yaml.YAMLError as exc:
        raise ProfileValidationError("profile", "invalid YAML document") from exc
    if root is not None:
        _reject_duplicate_keys(root)
        _enforce_valid_until_scalar(root)
    try:
        parsed = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ProfileValidationError("profile", "invalid YAML document") from exc
    if type(parsed) is not dict:
        raise ProfileValidationError("profile", "profile must be a YAML mapping")
    return parsed


def _validation_failure(error: ValidationError) -> ProfileValidationError:
    first = error.errors()[0]
    path = ".".join(str(part).lower() for part in first.get("loc", ())) or "profile"
    return ProfileValidationError(path, str(first.get("msg", "invalid value")))


def _validate_document(data: dict[Any, Any], digest: str) -> EnvironmentProfile:
    for key in data:
        if type(key) is not str:
            raise ProfileValidationError("profile", "top-level YAML keys must be strings")
        if key not in _TOP_LEVEL_FIELDS:
            raise ProfileValidationError(key.lower(), "unknown field")
    approval = data.get("approval")
    if "approval" in data and not isinstance(approval, dict):
        raise ProfileValidationError("approval", "must be a mapping")
    if isinstance(approval, dict):
        for key in approval:
            if type(key) is not str:
                raise ProfileValidationError("approval", "approval YAML keys must be strings")
            if key != "trusted_keys":
                raise ProfileValidationError(f"approval.{key.lower()}", "unknown field")
    try:
        return EnvironmentProfile(**data, digest=digest)
    except ValidationError as exc:
        raise _validation_failure(exc) from exc


def parse_environment_profile_schema(path: Path) -> EnvironmentProfile:
    """Strictly parse a profile and digest its exact bytes without an expiry decision."""
    try:
        profile_bytes = Path(path).read_bytes()
    except OSError as exc:
        raise ProfileValidationError("profile", "profile file cannot be read") from exc
    digest = hashlib.sha256(profile_bytes).hexdigest()
    try:
        raw_text = profile_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProfileValidationError("profile", "profile must be UTF-8") from exc
    return _validate_document(_parse_yaml(raw_text), digest)


def load_environment_profile(
    path: Path,
    *,
    admission: Literal["experiment", "recovery"],
    lock_profile_digest: str | None = None,
) -> EnvironmentProfile:
    """Load a strict profile without contacting Kubernetes, Dynatrace, or a subprocess."""
    if admission not in ("experiment", "recovery"):
        raise ProfileValidationError("admission", "must be experiment or recovery")
    profile = parse_environment_profile_schema(path)
    digest = profile.digest
    expired = profile.valid_until <= datetime.now(UTC)
    if admission == "experiment" and expired:
        raise ProfileValidationError("valid_until", "profile is expired")
    if admission == "recovery":
        if lock_profile_digest is not None and lock_profile_digest != digest:
            raise ProfileValidationError("digest", "profile digest does not match the durable lock")
        if expired and lock_profile_digest is None:
            raise ProfileValidationError(
                "digest", "expired recovery profile requires the durable lock digest"
            )
    return profile
