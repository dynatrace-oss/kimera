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
from typing import Annotated, Literal, Self

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    model_validator,
)


def _text(value: str) -> str:
    if not value.strip() or "\0" in value:
        raise ValueError("expected nonblank text without a null character")
    return value


def _utc(value: datetime) -> datetime:
    try:
        return value.astimezone(UTC)
    except OverflowError as exc:
        raise ValueError("instant outside UTC datetime range") from exc


_Text = Annotated[str, AfterValidator(_text)]
_Instant = Annotated[AwareDatetime, AfterValidator(_utc)]
_Days = Annotated[int, Field(gt=0, strict=True)]


class _Record(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", revalidate_instances="always")


class NodeKind(StrEnum):
    """Kinds of entities described by evidence."""

    CLUSTER = "cluster"
    NAMESPACE = "namespace"
    WORKLOAD = "workload"
    CONTAINER = "container"
    IMAGE = "image"
    PACKAGE = "package"
    VULNERABILITY = "vulnerability"
    EXPOSURE = "exposure"
    SECURITY_CONTROL = "security_control"
    RUNTIME_EVENT = "runtime_event"
    DYNATRACE_ENTITY = "dynatrace_entity"
    VALIDATION_RUN = "validation_run"
    OPERATION = "operation"
    FINDING = "finding"


class EdgeKind(StrEnum):
    """Recorded relationships, not instructions."""

    OBSERVED_WORKLOAD = "observed_workload"
    CONTAINS = "contains"
    AFFECTS = "affects"
    REPORTS = "reports"


class ProviderRef(_Record):
    """An opaque native identifier in one provider environment and entity kind."""

    source: _Text
    environment: _Text
    kind: _Text
    native_id: _Text


class WorkloadRevision(_Record):
    """An unresolved rollout revision identifies no specific rollout."""

    cluster: _Text
    workload_uid: _Text
    rollout_revision: _Text | None = None


class Provenance(_Record):
    """Observation time is independent of the asserted half-open validity interval."""

    source: _Text
    source_version: _Text
    observed_at: _Instant
    valid_from: _Instant
    valid_until: _Instant | None = None
    confidence: Annotated[float, Field(ge=0, le=1, allow_inf_nan=False, strict=True)]

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if self.valid_until is not None and self.valid_until <= self.valid_from:
            raise ValueError("valid_until must follow valid_from")
        return self

    def covers(self, instant: datetime) -> bool:
        """Return whether an instant lies within the half-open interval."""
        return self.valid_from <= instant and (
            self.valid_until is None or instant < self.valid_until
        )


class EvidenceNode(Provenance):
    """One observation of a provider entity. Its native reference need not be unique."""

    node_id: _Text
    kind: NodeKind
    ref: ProviderRef
    display_name: _Text | None = None
    workload: WorkloadRevision | None = None

    @model_validator(mode="after")
    def _source_matches(self) -> Self:
        if self.ref.source != self.source:
            raise ValueError("native reference and observation sources differ")
        return self


class TemporalEdge(Provenance):
    """A directed relationship between two node observation keys."""

    edge_id: _Text
    kind: EdgeKind
    source_id: _Text
    target_id: _Text

    def check_endpoints(self, source: EvidenceNode, target: EvidenceNode) -> None:
        """Check the observation and its full interval against both independently supplied nodes."""
        if (source.node_id, target.node_id) != (self.source_id, self.target_id):
            raise ValueError("edge keys do not match endpoint observations")
        for node in (source, target):
            if (
                not node.covers(self.observed_at)
                or self.valid_from < node.valid_from
                or node.valid_until is not None
                and (self.valid_until is None or self.valid_until > node.valid_until)
            ):
                raise ValueError(f"edge outside endpoint validity: {node.node_id}")
        if self.kind == EdgeKind.OBSERVED_WORKLOAD:
            if (
                source.node_id == target.node_id
                or target.kind != NodeKind.WORKLOAD
                or source.workload is None
                or source.workload.rollout_revision is None
                or source.workload != target.workload
                or not source.covers(source.observed_at)
                or not target.covers(source.observed_at)
            ):
                raise ValueError("source observation does not identify a valid target revision")
        elif NodeKind.WORKLOAD in (source.kind, target.kind):
            raise ValueError("workload endpoints require an observed_workload relationship")


class ObjectVersion(_Record):
    """Exact version of an object in S3-compatible storage."""

    storage_type: Literal["s3"]
    bucket: _Text
    key: _Text
    version_id: _Text

    @model_validator(mode="after")
    def _immutable_version(self) -> Self:
        if self.version_id == "null":
            raise ValueError("the S3 null version is not immutable")
        return self


class Lifecycle(_Record):
    """Deployment-declared lifecycle settings, not an inspection of the bucket."""

    bucket: _Text
    prefix: _Text
    versioning_enabled: StrictBool
    current_days: _Days
    noncurrent_days: _Days


class EvidenceBundle(_Record):
    """Metadata for a run-owned object. Expiry is a logical cutoff measured from storage."""

    run_id: _Text
    object_ref: ObjectVersion
    schema_version: _Text
    sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$", max_length=64)]
    provider_refs: Annotated[tuple[ProviderRef, ...], Field(min_length=1)]
    redaction: Literal["redacted", "unredacted"]
    stored_at: _Instant
    expires_at: _Instant
    retention_days: _Days
    lifecycle: Lifecycle

    @model_validator(mode="after")
    def _retention_matches(self) -> Self:
        policy = self.lifecycle
        lifetime = self.expires_at - self.stored_at
        if (
            not policy.versioning_enabled
            or policy.bucket != self.object_ref.bucket
            or not self.object_ref.key.startswith(policy.prefix)
            or policy.current_days != self.retention_days
            or policy.noncurrent_days != self.retention_days
            or lifetime.days != self.retention_days
            or lifetime.seconds
            or lifetime.microseconds
        ):
            raise ValueError("versioning, lifecycle scope, retention and expiry must match")
        return self


class EvidenceGraph(_Record):
    """A closed interchange document. Node and edge keys have separate namespaces."""

    nodes: tuple[EvidenceNode, ...]
    edges: tuple[TemporalEdge, ...]
    bundles: tuple[EvidenceBundle, ...] = ()

    @model_validator(mode="after")
    def _relationships(self) -> Self:
        nodes = {node.node_id: node for node in self.nodes}
        if (
            len(nodes) != len(self.nodes)
            or len({edge.edge_id for edge in self.edges}) != len(self.edges)
            or len({bundle.object_ref for bundle in self.bundles}) != len(self.bundles)
        ):
            raise ValueError("duplicate observation or object version key")
        for edge in self.edges:
            if edge.source_id not in nodes or edge.target_id not in nodes:
                raise ValueError("dangling edge endpoint")
            edge.check_endpoints(nodes[edge.source_id], nodes[edge.target_id])
        for bundle in self.bundles:
            if bundle.run_id not in nodes or nodes[bundle.run_id].kind != NodeKind.VALIDATION_RUN:
                raise ValueError("bundle owner must be a validation run observation")
        return self
