# Copyright 2026 Dynatrace LLC
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from kimera.container.assessment.multi_provider import assess_multi_provider
from kimera.domain.provider_capabilities import CapabilityRequest, EvidenceKind, ProviderRegistry

if TYPE_CHECKING:
    from kimera.container.integrations.falco import FalcoRequest, RetainedFile

ALERTS = Path(__file__).parent / "fixtures" / "falco" / "inventory.jsonl"
START = datetime(2026, 1, 1, tzinfo=UTC)
END = START + timedelta(minutes=1)
POD = "ebb5eda2-784b-4881-900c-627c8dc270da"


def _request() -> FalcoRequest:
    from kimera.container.integrations.falco import FalcoRequest

    return FalcoRequest(
        cluster_uid="cluster-east", namespace="library", pod_uid=POD, start=START, end=END
    )


def _file(path: Path, **metadata: object) -> RetainedFile:
    from kimera.container.integrations.falco import RetainedFile

    return RetainedFile.model_validate(
        {
            "path": path,
            "cluster_uid": "cluster-east",
            "run_id": "collector-run-1",
            "falco_version": "0.40.0",
            "rules_version": "inventory/1",
            "driver_schema_version": "3.5.0",
            "retained_from": START,
            "retained_until": END,
            "flushed_through": END,
            "dropped_events": 0,
            "buffered": False,
            **metadata,
        }
    )


def test_correlate_a_retained_alert() -> None:
    from kimera.container.integrations.falco import read_falco_events

    result = read_falco_events(_request(), [_file(ALERTS)])
    assert result.formatter_revision == "ce4b4408988dc0be4aaff4bb06aa184ee1f14da3"
    assert len(result.alerts) == 1
    alert = result.alerts[0]
    (signal,) = result.observations
    assert (alert.source, alert.rule, alert.event_time, alert.hostname, alert.event_number) == (
        "syscall",
        "Inventory heartbeat",
        "2026-01-01T00:00:00.000000001Z",
        "worker-a",
        41,
    )
    assert (alert.falco_version, alert.rules_version, alert.driver_schema_version) == (
        "0.40.0",
        "inventory/1",
        "3.5.0",
    )
    assert (alert.copies[0].path, alert.copies[0].line, alert.copies[0].arrived_at) == (
        ALERTS,
        1,
        None,
    )
    assert signal.ref == alert.ref and signal.ref.source == "falco"
    assert (signal.scope.cluster_uid, signal.scope.namespace, signal.scope.pod_uid) == (
        "cluster-east",
        "library",
        POD,
    )
    assert (signal.scope.start, signal.scope.end, signal.observed_at, signal.assertion) == (
        START,
        END,
        START,
        "PRESENT",
    )
    assert signal.confidence is None and signal.collected_at is not None
    assessment = assess_multi_provider(as_of=signal.collected_at, observations=result.observations)
    assert (
        assessment.observations == result.observations
        and assessment.exploitability == "INCONCLUSIVE"
    )
    declared = ProviderRegistry([result.provider]).negotiate(
        CapabilityRequest(
            source="falco",
            environment="cluster-east",
            required=frozenset({EvidenceKind.RUNTIME_EVENTS}),
            optional=frozenset({EvidenceKind.VULNERABILITY_FINDINGS, EvidenceKind.QUERY}),
        )
    )
    assert declared.available == {EvidenceKind.RUNTIME_EVENTS}
    assert declared.missing_optional == {EvidenceKind.VULNERABILITY_FINDINGS, EvidenceKind.QUERY}


def test_reconcile_duplicate_and_delayed_alerts(tmp_path: Path) -> None:
    from kimera.container.integrations.falco import read_falco_events

    native = json.loads(ALERTS.read_bytes().splitlines()[0])
    rotated = tmp_path / "alerts.1"
    later = END + timedelta(hours=2)
    distinct = native | {"output_fields": native["output_fields"] | {"evt.num": 42}}
    rotated.write_text("\n".join(map(json.dumps, (native, distinct))) + "\n")
    result = read_falco_events(
        _request(), [_file(ALERTS), _file(rotated, arrivals={1: later, 2: later})]
    )
    assert [a.event_number for a in result.alerts] == [41, 42]
    first, second = result.alerts
    assert first.ref != second.ref
    assert [c.arrived_at for c in first.copies] == [None, later]
    assert first.copies[1].delivery_delay_ns == 7_259_999_999_999
    assert first.copies[1].path == rotated and first.copies[1].line == 1
    assert all(o.observed_at == START for o in result.observations)
    restarted = read_falco_events(
        _request(), [_file(ALERTS), _file(rotated, run_id="collector-run-2")]
    )
    assert len({a.ref for a in restarted.alerts}) == 3
    unknown = read_falco_events(_request(), [_file(ALERTS), _file(rotated, run_id=None)])
    assert len(unknown.alerts) == 3 and "unproven_identity" in {g.reason for g in unknown.gaps}
    del native["output_fields"]["evt.num"]
    rotated.write_text((json.dumps(native) + "\n") * 2)
    occurrences = read_falco_events(_request(), [_file(rotated), _file(rotated)])
    assert [len(a.copies) for a in occurrences.alerts] == [2, 2]
    assert len({a.ref for a in occurrences.alerts}) == 2


def test_report_incomplete_delivery(tmp_path: Path) -> None:
    from kimera.container.integrations.falco import read_falco_events

    truncated = tmp_path / "truncated"
    truncated.write_bytes(ALERTS.read_bytes().splitlines(keepends=True)[0] + b'{"partial":')
    result = read_falco_events(
        _request(),
        [
            _file(
                truncated,
                retained_from=START + timedelta(seconds=5),
                buffered=True,
                flushed_through=None,
                dropped_events=3,
            )
        ],
    )
    assert len(result.alerts) == 1
    assert {g.reason for g in result.gaps} >= {
        "retention_gap",
        "buffered",
        "unknown_watermark",
        "dropped_events",
        "truncated_record",
    }
    assert [(o.assertion, o.coverage) for o in result.observations] == [("PRESENT", "PARTIAL")]
    native_drop = read_falco_events(_request(), [_file(ALERTS.parent / "drop.jsonl")])
    assert "syscall_drop" in {g.reason for g in native_drop.gaps}
    (drop,) = native_drop.gaps
    assert (drop.dropped_events, drop.reported_at) == (2, START + timedelta(seconds=2))
    assert native_drop.observations[0].assertion == "UNKNOWN"
    late_notice = tmp_path / "late-drop.jsonl"
    notice = json.loads((ALERTS.parent / "drop.jsonl").read_bytes())
    late_notice.write_text(json.dumps(notice | {"time": "2026-01-01T00:02:15.000000000Z"}) + "\n")
    assert read_falco_events(_request(), [_file(late_notice)]).gaps[0].reason == "syscall_drop"


def test_reject_unsupported_attribution(tmp_path: Path) -> None:
    from kimera.container.integrations.falco import ReadLimits, read_falco_events

    native = json.loads(ALERTS.read_bytes().splitlines()[0])
    fields = native["output_fields"]
    missing = tmp_path / "no-uid"
    missing.write_text(
        json.dumps(native | {"output_fields": fields | {"k8s.pod.uid": "<NA>"}}) + "\n"
    )
    result = read_falco_events(_request(), [_file(missing), _file(tmp_path / "missing")])
    assert not result.alerts
    assert {g.reason for g in result.gaps} >= {"missing_workload", "unreadable_file"}
    assert result.observations[0].assertion == "UNKNOWN"
    for metadata in (
        {"cluster_uid": None},
        {"cluster_uid": "cluster-west"},
        {"falco_version": "other"},
    ):
        assert not read_falco_events(_request(), [_file(ALERTS, **metadata)]).alerts
    limited = read_falco_events(_request(), [_file(ALERTS)], limits=ReadLimits(max_bytes=8))
    assert not limited.alerts and "byte_limit" in {g.reason for g in limited.gaps}
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    unavailable = read_falco_events(_request(), [_file(fifo)])
    assert unavailable.observations[0].coverage == "UNAVAILABLE"
    assert unavailable.provider.health == "unavailable"


def test_rotation_preserves_open_descriptor_and_reports_coverage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from kimera.container.integrations.falco import read_falco_events

    active = tmp_path / "alerts.jsonl"
    archive = tmp_path / "alerts.1"
    active.write_bytes(ALERTS.read_bytes())
    original = Path.stat

    def rotate(path: Path, *, follow_symlinks: bool = True) -> os.stat_result:
        if path == active:
            path.rename(archive)
            path.write_bytes(b"")
        return original(path, follow_symlinks=follow_symlinks)

    segment = _file(active)
    with monkeypatch.context() as patch:
        patch.setattr(Path, "stat", rotate)
        result = read_falco_events(_request(), [segment])
    assert active.read_bytes() == b"" and archive.read_bytes() == ALERTS.read_bytes()
    assert result.observations[0].assertion == "PRESENT"
    assert {g.reason for g in result.gaps} == {"file_changed"}


def test_bounds_count_nonmatching_and_invalid_lines_across_files(tmp_path: Path) -> None:
    from kimera.container.integrations.falco import ReadLimits, read_falco_events

    lines = ALERTS.read_bytes().splitlines(keepends=True)
    other = tmp_path / "other.jsonl"
    other.write_bytes(b"bad\n" + lines[1])
    for limits, reason in [
        (ReadLimits(max_files=1), "file_limit"),
        (ReadLimits(max_rows=2), "row_limit"),
        (ReadLimits(max_bytes=sum(map(len, [b"bad\n", lines[1]]))), "byte_limit"),
    ]:
        result = read_falco_events(_request(), [_file(other), _file(ALERTS)], limits=limits)
        assert not result.alerts
        assert {g.reason for g in result.gaps} >= {"malformed_json", reason}
    other.write_bytes(b"x" * (len(lines[0]) + 1) + b"\n" + lines[0])
    limited = read_falco_events(
        _request(), [_file(other)], limits=ReadLimits(max_line_bytes=len(lines[0]))
    )
    assert [g.reason for g in limited.gaps] == ["line_limit"]
    assert limited.alerts[0].copies[0].line == 2
    prefix = read_falco_events(
        _request(), [_file(ALERTS)], limits=ReadLimits(max_bytes=len(lines[0]))
    )
    assert [o.assertion for o in prefix.observations] == ["PRESENT"]
    assert prefix.observations[0].coverage == "PARTIAL"


def test_retention_holes_are_intervals_and_empty_reads_make_no_negative(tmp_path: Path) -> None:
    from kimera.container.integrations.falco import read_falco_events

    empty = tmp_path / "empty"
    empty.touch()
    left, right = START + timedelta(seconds=10), START + timedelta(seconds=20)
    hole = read_falco_events(
        _request(), [_file(empty, retained_from=right), _file(empty, retained_until=left)]
    )
    assert [(g.start, g.end) for g in hole.gaps] == [(left, right)]
    adjacent = read_falco_events(
        _request(), [_file(empty, retained_from=left), _file(empty, retained_until=left)]
    )
    assert not adjacent.gaps
    assert adjacent.observations[0].assertion == "UNKNOWN"
    absent = read_falco_events(_request(), [])
    assert absent.observations[0].coverage == "UNAVAILABLE"
    unknown = read_falco_events(
        _request(),
        [
            _file(
                ALERTS,
                retained_from=None,
                dropped_events=None,
                buffered=None,
                flushed_through=START,
                rules_version=None,
            )
        ],
    )
    assert unknown.alerts[0].rules_version is None
    assert "retention_unverified" in {g.reason for g in unknown.gaps}
    assert "retention_gap" not in {g.reason for g in unknown.gaps}
    assert {g.reason for g in unknown.gaps} >= {
        "unknown_retention",
        "unknown_buffering",
        "unknown_drops",
        "delivery_pending",
        "unknown_versions",
    }


def test_malformed_records_cannot_hide_a_later_positive(tmp_path: Path) -> None:
    from kimera.container.integrations.falco import read_falco_events

    raw = ALERTS.read_bytes().splitlines(keepends=True)[0]
    native = json.loads(raw)
    bad_time = native | {"time": "2026-02-31T00:00:00.000000000Z"}
    wrong_clock = native | {"output_fields": native["output_fields"] | {"evt.time": 7}}
    parsed = tmp_path / "mixed.jsonl"
    parsed.write_bytes(
        b"\xff\n"
        + raw.replace(b'"rule":', b'"rule":"other","rule":')
        + json.dumps(bad_time).encode()
        + b"\n"
        + json.dumps(wrong_clock).encode()
        + b"\n"
        + raw
    )
    result = read_falco_events(_request(), [_file(parsed, arrivals={5: START})])
    assert [(g.reason, g.line) for g in result.gaps] == [
        ("malformed_json", 1),
        ("malformed_json", 2),
        ("invalid_time", 3),
        ("conflicting_time", 4),
        ("arrival_precedes_event", 5),
    ]
    assert result.alerts[0].copies[0].delivery_delay_ns == -1
