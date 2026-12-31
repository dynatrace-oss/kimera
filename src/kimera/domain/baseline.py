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

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any, Literal, Self
from uuid import UUID

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictStr,
    model_validator,
)

from .object_ref import ObjectRef


def _text(value: str) -> str:
    if not value.strip() or "\0" in value:
        raise ValueError("expected nonblank text without a null character")
    return value


def _utc(value: datetime) -> datetime:
    return value.astimezone(UTC)


def _json_pointer(value: str) -> str:
    if value == "":
        return value
    if not value.startswith("/"):
        raise ValueError("field_path must be an RFC 6901 JSON Pointer")
    for token in value[1:].split("/"):
        index = 0
        while index < len(token):
            if token[index] == "~":
                if index + 1 >= len(token) or token[index + 1] not in "01":
                    raise ValueError("field_path contains an invalid JSON Pointer escape")
                index += 2
            else:
                index += 1
    return value


_Text = Annotated[StrictStr, AfterValidator(_text)]
_JsonPointer = Annotated[StrictStr, AfterValidator(_json_pointer)]
_Instant = Annotated[AwareDatetime, AfterValidator(_utc)]
_PositiveInt = Annotated[int, Field(gt=0, strict=True)]
_NonNegativeInt = Annotated[int, Field(ge=0, strict=True)]


class _Record(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class MeasurementCategory(StrEnum):
    """Fixed measurement categories required in every authorized environment."""

    APPLICATION = "application"
    CLOUD_METADATA = "cloud_metadata"
    KUBERNETES_API = "kubernetes_api"
    CROSS_NAMESPACE = "cross_namespace"


class MeasurementProtocol(StrEnum):
    """The only protocols supported by the fixed matrix."""

    TCP = "tcp"
    HTTP = "http"


class MeasurementExecutionPoint(StrEnum):
    """Where one measurement runs."""

    OPERATOR = "operator"
    RUN_PROBE = "run_probe"


class MeasurementOutcome(StrEnum):
    """Semantic outcomes. Diagnostics may be carried separately without affecting equality."""

    OPEN = "open"
    CLOSED = "closed"
    UNKNOWN = "unknown"
    STATUS_1XX = "status_1xx"
    STATUS_2XX = "status_2xx"
    STATUS_3XX = "status_3xx"
    STATUS_4XX = "status_4xx"
    STATUS_5XX = "status_5xx"
    UNREACHABLE = "unreachable"


_TCP_OUTCOMES = frozenset(
    {MeasurementOutcome.OPEN, MeasurementOutcome.CLOSED, MeasurementOutcome.UNKNOWN}
)
_HTTP_OUTCOMES = frozenset(
    {
        MeasurementOutcome.STATUS_1XX,
        MeasurementOutcome.STATUS_2XX,
        MeasurementOutcome.STATUS_3XX,
        MeasurementOutcome.STATUS_4XX,
        MeasurementOutcome.STATUS_5XX,
        MeasurementOutcome.UNREACHABLE,
        MeasurementOutcome.UNKNOWN,
    }
)
_NEGATIVE_CATEGORIES = frozenset(
    {
        MeasurementCategory.CLOUD_METADATA,
        MeasurementCategory.KUBERNETES_API,
        MeasurementCategory.CROSS_NAMESPACE,
    }
)


class Measurement(_Record):
    """One immutable member of the environment's fixed measurement matrix."""

    name: _Text
    category: MeasurementCategory
    protocol: MeasurementProtocol
    destination: _Text
    port: Annotated[int, Field(ge=1, le=65535, strict=True)]
    path: _Text | None = None
    timeout_seconds: _PositiveInt
    retries: _NonNegativeInt
    execution_point: MeasurementExecutionPoint

    @model_validator(mode="after")
    def _validate_measurement(self) -> Self:
        if self.protocol is MeasurementProtocol.HTTP and (
            self.path is None or not self.path.startswith("/")
        ):
            raise ValueError("http measurements require a path beginning with /")
        if (
            self.category in _NEGATIVE_CATEGORIES
            and self.execution_point is not MeasurementExecutionPoint.RUN_PROBE
        ):
            raise ValueError("negative-control measurements require run_probe execution")
        return self


class MeasurementMatrix(_Record):
    """Complete fixed matrix, identical before mutation and after cleanup."""

    measurements: tuple[Measurement, ...]

    @model_validator(mode="after")
    def _validate_matrix(self) -> Self:
        names = [measurement.name for measurement in self.measurements]
        if len(names) != len(set(names)):
            raise ValueError("measurement names must be unique")
        missing = set(MeasurementCategory) - {
            measurement.category for measurement in self.measurements
        }
        if missing:
            raise ValueError(
                "measurement matrix is missing categories: "
                + ", ".join(sorted(category.value for category in missing))
            )
        return self


class MeasurementOutcomeRecord(_Record):
    """One measured outcome with optional non-semantic diagnostic detail."""

    name: _Text
    protocol: MeasurementProtocol
    outcome: MeasurementOutcome
    detail: str | None = None

    @model_validator(mode="after")
    def _validate_outcome(self) -> Self:
        valid = _TCP_OUTCOMES if self.protocol is MeasurementProtocol.TCP else _HTTP_OUTCOMES
        if self.outcome not in valid:
            raise ValueError("measurement outcome is invalid for its protocol")
        return self


class ObjectSnapshot(_Record):
    """Typed desired state for one baseline object, excluding server-owned fields."""

    object_ref: ObjectRef
    desired_state: dict[str, Any] = Field(default_factory=dict)


class BaselineDocument(_Record):
    """Baseline state. Durable use requires the metadata checked by ``validate_durable``."""

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        populate_by_name=True,
        serialize_by_alias=True,
    )

    schema_version: Literal[1] = 1
    run_id: UUID | None = None
    cluster_uid: _Text | None = None
    namespace_uid: _Text | None = None
    profile_digest: Annotated[str | None, Field(pattern=r"^[0-9a-f]{64}$")] = None
    captured_at: _Instant | None = None
    snapshots: tuple[ObjectSnapshot, ...] = Field(
        default_factory=tuple,
        alias="objects",
        serialization_alias="objects",
    )

    def validate_durable(self) -> Self:
        """Require the cross-file consistency metadata every persisted baseline carries."""
        missing = tuple(
            field
            for field in (
                "run_id",
                "cluster_uid",
                "namespace_uid",
                "profile_digest",
                "captured_at",
            )
            if getattr(self, field) is None
        )
        if missing:
            raise ValueError("durable baseline is missing fields: " + ", ".join(missing))
        return self


class DifferenceKind(StrEnum):
    """Semantic baseline difference classification."""

    FIELD_CHANGED = "field_changed"
    MISSING_OBJECT = "missing_object"
    NEW_OBJECT = "new_object"
    UID_CHANGED = "uid_changed"


class BaselineDifference(_Record):
    """One exact object/field difference. Values are omitted to avoid secret capture."""

    object_ref: ObjectRef
    field_path: _JsonPointer
    kind: DifferenceKind = DifferenceKind.FIELD_CHANGED


class BaselineComparison(_Record):
    """Semantic comparison result over typed snapshots."""

    matches: bool
    differences: tuple[BaselineDifference, ...] = ()
