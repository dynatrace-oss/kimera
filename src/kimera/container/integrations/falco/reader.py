# Copyright 2026 Dynatrace LLC
# SPDX-License-Identifier: Apache-2.0
import os
import stat
from collections import defaultdict
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from kimera.container.assessment.multi_provider import Observation, Scope
from kimera.domain.evidence_graph import ProviderRef
from kimera.domain.provider_capabilities import (
    EvidenceKind,
    ProviderDescriptor,
    ProviderHealth,
    ProviderLimits,
)

from .models import (
    FALCO_VERSION,
    AlertCopy,
    FalcoAlert,
    FalcoRequest,
    FalcoResult,
    Gap,
    ReadLimits,
    RetainedFile,
)
from .native import decode_alert, text

_LIMITS = ReadLimits()


def _snapshot(path: Path, remaining: int) -> tuple[bytes, os.stat_result, bool]:
    # O_NONBLOCK prevents waiting on a FIFO swapped in before the descriptor check.
    def open_readonly(name: str, flags: int) -> int:
        return os.open(name, flags | getattr(os, "O_NONBLOCK", 0))

    with open(path, "rb", buffering=0, opener=open_readonly) as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise OSError("not a regular file")
        payload = stream.read(min(remaining, before.st_size))
        after = os.fstat(stream.fileno())
        try:
            current = path.stat()
        except OSError:
            return payload, before, True
        return (
            payload,
            before,
            (
                not os.path.samestat(before, current)
                or before.st_size != after.st_size
                or before.st_mtime_ns != after.st_mtime_ns
                or len(payload) < min(remaining, before.st_size)
            ),
        )


def _delivery(request: FalcoRequest, file: RetainedFile) -> list[Gap]:
    reasons = []
    if file.retained_from is None or file.retained_until is None:
        reasons.append("unknown_retention")
    if file.flushed_through is None:
        reasons.append("unknown_watermark")
    elif file.flushed_through < min(request.end, file.retained_until or request.end):
        reasons.append("delivery_pending")
    if file.buffered is None:
        reasons.append("unknown_buffering")
    elif file.buffered and ("unknown_watermark" in reasons or "delivery_pending" in reasons):
        reasons.append("buffered")
    if file.dropped_events is None:
        reasons.append("unknown_drops")
    elif file.dropped_events:
        reasons.append("dropped_events")
    if text(file.rules_version) is None or text(file.driver_schema_version) is None:
        reasons.append("unknown_versions")
    return [Gap(reason=reason, path=file.path) for reason in reasons]


def _retention_gaps(
    request: FalcoRequest, intervals: list[tuple[datetime, datetime]], reason: str
) -> list[Gap]:
    cursor = request.start
    gaps = []
    for start, end in sorted(intervals):
        if end <= cursor or start >= request.end:
            continue
        if start > cursor:
            gaps.append(Gap(reason=reason, start=cursor, end=start))
        cursor = max(cursor, end)
    if cursor < request.end:
        gaps.append(Gap(reason=reason, start=cursor, end=request.end))
    return gaps


def read_falco_events(
    request: FalcoRequest, files: Sequence[RetainedFile], *, limits: ReadLimits = _LIMITS
) -> FalcoResult:
    """Read only the supplied retained file segments. Never infer absence from an empty read."""
    request, limits = FalcoRequest.model_validate(request), ReadLimits.model_validate(limits)
    selected = tuple(RetainedFile.model_validate(file) for file in files[: limits.max_files])
    gaps = [Gap(reason="file_limit")] if len(selected) < len(files) else []
    records: dict[ProviderRef, FalcoAlert] = {}
    copies: defaultdict[ProviderRef, list[AlertCopy]] = defaultdict(list)
    intervals: list[tuple[datetime, datetime]] = []
    remaining = limits.max_bytes
    rows = 0
    readable = False
    for file in selected:
        if not text(file.cluster_uid):
            gaps.append(Gap(reason="unknown_cluster", path=file.path))
            continue
        if file.cluster_uid != request.cluster_uid:
            continue
        if file.falco_version != FALCO_VERSION:
            gaps.append(Gap(reason="unsupported_version", path=file.path))
            continue
        if rows >= limits.max_rows:
            gaps.append(Gap(reason="row_limit", path=file.path))
            break
        try:
            payload, before, changed = _snapshot(file.path, remaining)
        except (OSError, ValueError):
            gaps.append(Gap(reason="unreadable_file", path=file.path))
            continue
        readable = True
        gaps.extend(_delivery(request, file))
        if file.retained_from and file.retained_until:
            intervals.append((file.retained_from, file.retained_until))
        if changed:
            gaps.append(Gap(reason="file_changed", path=file.path))
        if len(payload) < before.st_size:
            gaps.append(
                Gap(
                    reason="byte_limit" if len(payload) == remaining else "short_read",
                    path=file.path,
                )
            )
        remaining -= len(payload)
        offset = line = 0
        while offset < len(payload):
            if rows >= limits.max_rows:
                gaps.append(Gap(reason="row_limit", path=file.path, line=line + 1))
                break
            rows += 1
            line += 1
            end = payload.find(b"\n", offset)
            if end < 0:
                gaps.append(Gap(reason="truncated_record", path=file.path, line=line))
                break
            if end + 1 - offset > limits.max_line_bytes:
                gaps.append(Gap(reason="line_limit", path=file.path, line=line))
            else:
                try:
                    alert = decode_alert(
                        payload[offset:end],
                        request,
                        file,
                        line,
                        (before.st_dev, before.st_ino, before.st_ctime_ns, offset),
                    )
                except ValueError as exc:
                    gaps.append(Gap(reason=str(exc), path=file.path, line=line))
                else:
                    if isinstance(alert, Gap):
                        gaps.append(alert)
                    elif alert is not None:
                        if not text(alert.run_id) or alert.event_number is None:
                            gaps.append(Gap(reason="unproven_identity", path=file.path, line=line))
                        if (delay := alert.copies[0].delivery_delay_ns) is not None and delay < 0:
                            gaps.append(
                                Gap(reason="arrival_precedes_event", path=file.path, line=line)
                            )
                        records.setdefault(alert.ref, alert)
                        copies[alert.ref].extend(alert.copies)
            offset = end + 1

    unknown_extent = not readable or any(
        g.reason
        in {
            "unknown_retention",
            "file_limit",
            "row_limit",
            "unreadable_file",
            "unknown_cluster",
            "unsupported_version",
        }
        for g in gaps
    )
    gaps.extend(
        _retention_gaps(
            request, intervals, "retention_unverified" if unknown_extent else "retention_gap"
        )
    )
    alerts = tuple(a.model_copy(update={"copies": tuple(copies[a.ref])}) for a in records.values())
    target = ProviderRef(
        source="kubernetes",
        environment=request.cluster_uid,
        kind="k8s.pod.uid",
        native_id=request.pod_uid,
    )
    scope = Scope(target=target, family="runtime_events", **request.model_dump())
    collected = datetime.now(UTC)
    coverage: Literal["PARTIAL", "COMPLETE", "UNAVAILABLE"] = (
        "UNAVAILABLE" if not readable else "PARTIAL" if gaps else "COMPLETE"
    )
    observations = tuple(
        Observation(
            claim="falco_rule_alert",
            subject=a.rule,
            scope=scope,
            ref=a.ref,
            assertion="PRESENT",
            coverage=coverage,
            observed_at=datetime.fromisoformat(a.event_time),
            collected_at=collected,
        )
        for a in alerts
    )
    if not observations:
        ref = ProviderRef(
            source="falco",
            environment=request.cluster_uid,
            kind="file_selection",
            native_id=request.pod_uid,
        )
        observations = (
            Observation(
                claim="falco_rule_alert",
                subject="retained alerts",
                scope=scope,
                ref=ref,
                assertion="UNKNOWN",
                coverage=coverage,
                collected_at=collected,
            ),
        )
    provider = ProviderDescriptor(
        source="falco",
        environment=request.cluster_uid,
        version="falco-events: v1",
        capabilities=frozenset({EvidenceKind.RUNTIME_EVENTS}),
        health=ProviderHealth.UNAVAILABLE
        if not readable
        else ProviderHealth.DEGRADED
        if gaps
        else ProviderHealth.HEALTHY,
        limits=ProviderLimits(max_bytes=limits.max_bytes, max_rows=limits.max_rows),
    )
    return FalcoResult(
        provider=provider,
        files=selected,
        alerts=alerts,
        gaps=tuple(gaps),
        observations=observations,
    )
