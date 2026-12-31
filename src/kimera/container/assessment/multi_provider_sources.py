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

import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Self

from pydantic import BaseModel, ConfigDict, model_validator

from kimera.container.integrations.dynatrace.evidence_provider import (
    EvidenceRequest,
    EvidenceResult,
    NativeEvidence,
)
from kimera.container.integrations.dynatrace.evidence_query import _literal
from kimera.domain.evidence_graph import ProviderRef, _Instant, _Text


class _Record(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", revalidate_instances="always")


class Scope(_Record):
    """Target of an assertion, independent of the source that made it."""

    target: ProviderRef
    bucket: _Text | None = None
    cluster_uid: _Text | None = None
    namespace: _Text | None = None
    pod_uid: _Text | None = None
    container_name: _Text | None = None
    family: _Text | None = None
    start: _Instant | None = None
    end: _Instant | None = None

    @model_validator(mode="after")
    def _period(self) -> Self:
        if (self.start is None) != (self.end is None) or (
            self.start is not None and self.end is not None and self.start >= self.end
        ):
            raise ValueError("scope needs an ordered period or no period")
        return self


class DynatraceRead(_Record):
    """Collector's original request, response, collection time and known query scope."""

    request: EvidenceRequest
    result: EvidenceResult
    observed_at: _Instant
    scope: Scope | None = None


_TABLES = {
    "vulnerability_findings": "security.events",
    "runtime_events": "events",
    "logs": "logs",
    "traces": "spans",
    "problems": "dt.davis.problems",
}


def _bound_scope(read: DynatraceRead, native: NativeEvidence) -> Scope:
    request, scope = read.request, read.scope
    if (
        scope is None
        or scope.target != native.entity
        or (
            native.entity.source != "dynatrace"
            or native.entity.environment != request.environment
            or scope.bucket != native.bucket
            or not re.fullmatch(r"[a-z][a-z0-9_-]{2,99}", native.bucket)
        )
    ):
        raise ValueError("native evidence does not match the recorded bucket or entity")
    start, end = request.start.astimezone(UTC), request.end.astimezone(UTC)
    family = request.family
    if (
        not start < end <= read.observed_at
        or scope.family not in (None, family)
        or (scope.start is not None and (scope.start, scope.end) != (start, end))
    ):
        raise ValueError("read does not match the recorded period or family")
    entity = f'"{_literal(native.entity.native_id)}"'
    pod_fields = (scope.cluster_uid, scope.namespace, scope.pod_uid, scope.container_name)
    target = scope.target
    if family in ("vulnerability_findings", "problems"):
        if any(pod_fields):
            raise ValueError("an entity query does not bind Kubernetes workload fields")
        predicate = (
            f'(event.type == "VULNERABILITY_STATE_REPORT_EVENT" and event.level == "ENTITY" and affected_entity.id == {entity})'
            f' or (event.type == "VULNERABILITY_FINDING" and dt.source_entity == {entity})'
            if family == "vulnerability_findings"
            else f"in({entity}, affected_entity_ids)"
        )
    else:
        pod = " and ".join(
            f'{key} == "{_literal(value or "")}"'
            for key, value in zip(
                ("k8s.cluster.uid", "k8s.namespace.name", "k8s.pod.uid"),
                pod_fields[:3],
                strict=True,
            )
        )
        if family == "runtime_events":
            if scope.container_name is not None:
                raise ValueError("Kubernetes events are pod-scoped")
            predicate = f'event.provider == "KUBERNETES_EVENT" and {pod}'
            target = ProviderRef(
                source="dynatrace",
                environment=request.environment,
                kind="k8s.pod.uid",
                native_id=scope.pod_uid or "",
            )
        else:
            predicate = f'{pod} and k8s.container.name == "{_literal(scope.container_name or "")}"'
    interval = "/".join(t.isoformat().replace("+00:00", "Z") for t in (start, end))
    prefix = f'fetch {_TABLES[family]}, bucket:{{"{native.bucket}"}}, timeframe:"{interval}", scanLimitGBytes:'
    match = re.fullmatch(
        re.escape(prefix)
        + r"[1-9][0-9]*"
        + re.escape(f"\n| filter {predicate}\n| limit ")
        + r"([1-9][0-9]*)",
        native.query,
    )
    limits = request.limits
    if (
        match is None
        or 0 in limits.model_dump().values()
        or (limits.max_rows is not None and int(match[1]) > limits.max_rows)
        or (
            limits.max_bytes is not None
            and len(native.model_dump_json().encode()) > limits.max_bytes
        )
        or (
            limits.max_lookback_seconds is not None
            and (end - start).total_seconds() > limits.max_lookback_seconds
        )
    ):
        raise ValueError("native query does not match the request and scope")
    return scope.model_copy(update={"target": target, "start": start, "end": end, "family": family})


def _timestamp(value: object) -> datetime | None:
    try:
        if type(value) is int or (isinstance(value, str) and re.fullmatch(r"-?[0-9]+", value)):
            return datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=int(value) // 1000)
        if isinstance(value, str):
            parsed = datetime.fromisoformat(value)
            return parsed.astimezone(UTC) if parsed.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None
    return None


def _record(
    scope: Scope, row: Mapping[str, object]
) -> tuple[str, str, ProviderRef, datetime] | None:
    observed = _timestamp(row.get("timestamp"))
    if (
        observed is None
        or scope.start is None
        or scope.end is None
        or not scope.start <= observed < scope.end
        or row.get("dt.system.bucket", scope.bucket) != scope.bucket
    ):
        return None
    ref_field = "event.id"
    if scope.family == "vulnerability_findings":
        finding = (
            row.get("event.type") == "VULNERABILITY_FINDING"
            and row.get("dt.source_entity") == scope.target.native_id
        )
        statuses = [
            row[key] for key in ("vulnerability.resolution.status", "event.status") if key in row
        ]
        open_state = (
            row.get("event.type") == "VULNERABILITY_STATE_REPORT_EVENT"
            and row.get("event.level") == "ENTITY"
            and row.get("affected_entity.id") == scope.target.native_id
            and bool(statuses)
            and all(status == "OPEN" for status in statuses)
        )
        if not (finding or open_state):
            return None
        subject = row.get("vulnerability.id")
        if not isinstance(subject, str) or not subject.strip() or "\0" in subject:
            return None
        if open_state and "event.id" not in row:
            ref_field = "vulnerability.id"
        claim = "vulnerability_finding"
    elif scope.family == "runtime_events" and (
        row.get("event.provider"),
        row.get("k8s.cluster.uid"),
        row.get("k8s.namespace.name"),
        row.get("k8s.pod.uid"),
    ) == ("KUBERNETES_EVENT", scope.cluster_uid, scope.namespace, scope.pod_uid):
        claim, subject = "query_records", scope.family
    else:
        return None
    native_id = row.get(ref_field)
    if not isinstance(native_id, str) or not native_id.strip() or "\0" in native_id:
        return None
    ref = ProviderRef(
        source="dynatrace",
        environment=scope.target.environment,
        kind=ref_field,
        native_id=native_id,
    )
    return claim, subject, ref, observed
