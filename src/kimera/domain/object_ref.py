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

from enum import StrEnum
from typing import Annotated, Self, TypeVar

from pydantic import AfterValidator, BaseModel, ConfigDict, StrictStr, model_validator


class ObjectScope(StrEnum):
    """Kubernetes object scope encoded explicitly so a null namespace is unambiguous."""

    NAMESPACED = "namespaced"
    CLUSTER = "cluster"


class ObjectRefValidationError(ValueError):
    """An object reference lacks identity required for a newly produced operation."""


def _text(value: str) -> str:
    if not value.strip() or "\0" in value:
        raise ValueError("expected nonblank text without a null character")
    return value


def _nullable_text(value: str | None) -> str | None:
    return None if value is None else _text(value)


_NullableText = Annotated[StrictStr | None, AfterValidator(_nullable_text)]
_ObjectRefT = TypeVar("_ObjectRefT", bound="ObjectRef")


class ObjectRef(BaseModel):
    """Typed object identity, nullable only to represent migrated legacy records."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    api_version: _NullableText = None
    kind: _NullableText = None
    name: _NullableText = None
    namespace: _NullableText = None
    scope: ObjectScope | None = None
    uid: _NullableText = None
    resource_version: _NullableText = None

    @model_validator(mode="after")
    def _validate_scope_namespace(self) -> Self:
        if self.scope is ObjectScope.CLUSTER and self.namespace is not None:
            raise ValueError("cluster-scoped object reference must have a null namespace")
        if self.scope is ObjectScope.NAMESPACED and self.namespace is None:
            raise ValueError("namespaced object reference requires a namespace")
        return self

    @property
    def missing_identity_fields(self) -> tuple[str, ...]:
        """Identity components absent from the migration-tolerant reference."""
        missing = tuple(
            field
            for field in ("api_version", "kind", "name", "scope")
            if getattr(self, field) is None
        )
        if self.scope is ObjectScope.NAMESPACED and self.namespace is None:
            return (*missing, "namespace")
        return missing

    @property
    def has_new_operation_identity(self) -> bool:
        """Whether the reference identifies one object for a newly produced operation."""
        return not self.missing_identity_fields

    def require_new_operation_identity(self) -> Self:
        """Return this reference after applying the strict new-operation identity rule."""
        return validate_new_operation_ref(self)


def validate_new_operation_ref(object_ref: _ObjectRefT) -> _ObjectRefT:
    """Require the object identity fields every newly produced v3 operation must carry."""
    missing = object_ref.missing_identity_fields
    if missing:
        raise ObjectRefValidationError(
            "object reference is missing identity fields: " + ", ".join(missing)
        )
    if object_ref.scope is ObjectScope.CLUSTER and object_ref.namespace is not None:
        raise ObjectRefValidationError("cluster-scoped object reference must have a null namespace")
    return object_ref
