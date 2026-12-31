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
import json
import re
from datetime import UTC, datetime
from typing import get_args

from kimera.container.assessment.multi_provider import Observation, Scope
from kimera.domain.evidence_graph import ProviderRef

from .model import ExportRequest, Family

_EVENTS = {*get_args(Family), "process_throttle", "rate_limit_info", "test"}
_TIMESTAMP = re.compile(
    r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)",
    re.ASCII,
)


def _object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _mapping(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ValueError("expected object")
    return value


def _text(value: object) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str) or not value.strip() or "\0" in value:
        raise ValueError("invalid native identifier")
    return value


def _stamp(value: object) -> tuple[datetime, int]:
    match = _TIMESTAMP.fullmatch(value) if isinstance(value, str) else None
    if not match:
        raise ValueError("invalid event timestamp")
    second = datetime.fromisoformat(match[1] + match[3]).astimezone(UTC)
    return second, int((match[2] or "").ljust(9, "0"))


def _bound(value: datetime) -> tuple[datetime, int]:
    return value.replace(microsecond=0), value.microsecond * 1000


def _scope(request: ExportRequest, namespace: str | None, container: str | None) -> Scope:
    return Scope(
        target=ProviderRef(
            source="tetragon",
            environment=request.environment,
            kind="node_name",
            native_id=request.node,
        ),
        namespace=namespace,
        container_name=container,
        family=request.family,
        start=request.start,
        end=request.end,
    )


def _extract(
    raw: bytes, request: ExportRequest, gaps: set[str]
) -> tuple[bytes, dict[str, object], Observation | None] | None:
    envelope = _mapping(json.loads(raw.decode("utf-8"), object_pairs_hook=_object))
    kinds = _EVENTS.intersection(envelope)
    if len(kinds) != 1:
        raise ValueError("expected one event family")
    family = kinds.pop()
    if family not in (request.family, "process_throttle", "rate_limit_info"):
        return None
    for wanted, key in ((request.node, "node_name"), (request.cluster_name, "cluster_name")):
        if wanted is not None and wanted != (actual := _text(envelope.get(key))):
            if actual is None:
                gaps.add("missing_scope")
            return None
    second, nanos = _stamp(envelope.get("time"))
    if not _bound(request.start) <= (second, nanos) < _bound(request.end):
        return None
    if family != request.family:
        gaps.add("producer_rate_limit")
        return None
    body = _mapping(envelope[family])
    process = {} if body.get("process") is None else _mapping(body["process"])
    pod = {} if process.get("pod") is None else _mapping(process["pod"])
    container = {} if pod.get("container") is None else _mapping(pod["container"])
    namespace, name = _text(pod.get("namespace")), _text(container.get("name"))
    selectors = (
        (request.namespace, namespace),
        (request.pod, _text(pod.get("name"))),
        (request.workload, _text(pod.get("workload"))),
        (request.workload_kind, _text(pod.get("workload_kind"))),
        (request.container, name),
    )
    for wanted, actual in selectors:
        if wanted is not None and wanted != actual:
            if actual is None:
                gaps.add("missing_scope")
            return None
    # Hash the complete envelope: exec_id identifies a process, not an individual event.
    digest = hashlib.sha256(
        json.dumps(
            envelope, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")
        ).encode()
    ).digest()
    if not (exec_id := _text(process.get("exec_id"))):
        gaps.add("missing_exec_id")
        return digest, envelope, None
    return (
        digest,
        envelope,
        Observation(
            claim=family,
            subject=exec_id,
            scope=_scope(request, namespace, name),
            ref=ProviderRef(
                source="tetragon",
                environment=request.environment,
                kind="exec_id",
                native_id=exec_id,
            ),
            assertion="PRESENT",
            coverage="PARTIAL",
            observed_at=second.replace(microsecond=nanos // 1000),
        ),
    )
