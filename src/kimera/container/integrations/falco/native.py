# Copyright 2026 Dynatrace LLC
# SPDX-License-Identifier: Apache-2.0
import hashlib
import json
import re
from datetime import UTC, datetime, timedelta
from typing import Never

from kimera.domain.evidence_graph import ProviderRef

from .models import FALCO_VERSION, AlertCopy, FalcoAlert, FalcoRequest, Gap, RetainedFile

_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.([0-9]{9})Z")
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_DROP = "Falco internal: syscall event drop"


def _object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def _nonfinite(value: str) -> Never:
    raise ValueError(value)


def text(value: object) -> str | None:
    """Reject missing field markers and strings that cannot identify a native record."""
    if (
        isinstance(value, str)
        and value.strip()
        and value.strip().casefold() not in ("<na>", "<none>", "n/a", "<nil>")
        and not re.search(r"[\x00\ud800-\udfff]", value)
    ):
        return value
    return None


def decode_alert(
    raw: bytes,
    request: FalcoRequest,
    file: RetainedFile,
    line: int,
    coordinates: tuple[int, int, int, int],
) -> FalcoAlert | Gap | None:
    """Decode a native match or loss notice. Invalid records carry a coverage reason."""
    try:
        row = json.loads(raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=_nonfinite)
        canonical = json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (ValueError, RecursionError) as exc:
        raise ValueError("malformed_json") from exc
    if not isinstance(row, dict) or not isinstance(fields := row.get("output_fields"), dict):
        raise ValueError("invalid_envelope")
    timestamp = text(row.get("time"))
    if timestamp is None or (match := _TIME.fullmatch(timestamp)) is None:
        raise ValueError("invalid_time")
    try:
        observed = datetime.fromisoformat(timestamp)
    except ValueError as exc:
        raise ValueError("invalid_time") from exc
    if row.get("source") == "internal" and row.get("rule") == _DROP:
        # Falco polls on incoming events. The prior poll time is not in the notice.
        if observed < request.start:
            return None
        count = fields.get("n_drops")
        return Gap(
            reason="syscall_drop",
            path=file.path,
            line=line,
            reported_at=observed,
            dropped_events=int(count)
            if isinstance(count, str) and re.fullmatch(r"[0-9]{1,20}", count)
            else None,
        )
    if row.get("source") != "syscall":
        raise ValueError("unsupported_source")
    epoch_seconds = (observed.replace(microsecond=0) - _EPOCH) // timedelta(seconds=1)
    nanos = epoch_seconds * 1_000_000_000 + int(match[1])
    for key in ("evt.time", "evt.time.iso8601", "evt.rawtime"):
        if key in fields and (type(fields[key]) is not int or fields[key] != nanos):
            raise ValueError("conflicting_time")
    if not request.start <= observed < request.end:
        return None
    namespace, pod = text(fields.get("k8s.ns.name")), text(fields.get("k8s.pod.uid"))
    if namespace is None or pod is None:
        raise ValueError("missing_workload")
    if (namespace, pod) != (request.namespace, request.pod_uid):
        return None
    rule, priority, host = (
        text(row.get("rule")),
        text(row.get("priority")),
        text(row.get("hostname")),
    )
    if rule is None or priority is None or host is None:
        raise ValueError("invalid_envelope")
    number = fields.get("evt.num")
    if type(number) is not int or not 0 < number < 2**64:
        number = None
    fingerprint = hashlib.sha256(canonical.encode("ascii")).hexdigest()
    origin = (
        ("capture", file.run_id, host, number)
        if text(file.run_id) and number is not None
        else ("file", file.run_id, *coordinates)
    )
    ref = ProviderRef(
        source="falco",
        environment=request.cluster_uid,
        kind="retained_alert",
        native_id=json.dumps(
            [*origin, rule, timestamp, file.rules_version, file.driver_schema_version, fingerprint],
            separators=(",", ":"),
        ),
    )
    arrived = file.arrivals.get(line)
    delay = ((arrived - _EPOCH) // timedelta(microseconds=1)) * 1000 - nanos if arrived else None
    copy = AlertCopy(
        path=file.path,
        line=line,
        sha256=hashlib.sha256(raw).hexdigest(),
        arrived_at=arrived,
        delivery_delay_ns=delay,
    )
    return FalcoAlert(
        ref=ref,
        source="syscall",
        hostname=host,
        rule=rule,
        priority=priority,
        namespace=namespace,
        pod_uid=pod,
        event_time=timestamp,
        event_number=number,
        run_id=file.run_id,
        falco_version=FALCO_VERSION,
        rules_version=file.rules_version,
        driver_schema_version=file.driver_schema_version,
        copies=(copy,),
    )
