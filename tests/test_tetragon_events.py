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

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from pydantic import ValidationError

from kimera.container.assessment.multi_provider import assess_multi_provider

if TYPE_CHECKING:
    from kimera.container.integrations.tetragon import Capabilities, ExportRequest

FIXTURES = Path(__file__).parent / "fixtures" / "tetragon"
EXPORT = FIXTURES / "process-exec.jsonl"
NATIVE = json.loads(EXPORT.read_bytes())
NODE = NATIVE["node_name"]
TIME = datetime(2023, 10, 6, 22, 3, 57, tzinfo=UTC)


def _request(**fields: object) -> ExportRequest:
    from kimera.container.integrations.tetragon import ExportRequest

    return ExportRequest.model_validate(
        {
            "environment": "demo",
            "node": NODE,
            "family": "process_exec",
            "start": TIME,
            "end": TIME + timedelta(seconds=1),
        }
        | fields
    )


def _capabilities(**fields: object) -> Capabilities:
    from kimera.container.integrations.tetragon import Capabilities

    return Capabilities.model_validate(
        {
            "environment": "demo",
            "node": NODE,
            "version": "1.3.0",
            "installed": True,
            "enabled_families": ["process_exec"],
            "kernel_release": "4.19.0-21-amd64",
            "btf": True,
            "required_features": True,
        }
        | fields
    )


def test_preserve_process_and_workload_identity() -> None:
    from kimera.container.integrations.tetragon import read_export

    result = read_export(EXPORT, _request(), _capabilities())
    assert result.events == (NATIVE,)
    assert result.capability.status == "AVAILABLE"
    assert not result.gaps
    report = assess_multi_provider(
        as_of=TIME + timedelta(seconds=1), observations=result.observations
    )
    (record,) = report.observations
    assert record.ref.native_id == record.subject == NATIVE["process_exec"]["process"]["exec_id"]
    assert (record.ref.source, record.ref.kind, record.ref.environment) == (
        "tetragon",
        "exec_id",
        "demo",
    )
    assert record.scope.target.native_id == NODE
    assert (record.scope.namespace, record.scope.container_name) == ("default", "spaceship")
    assert record.scope.pod_uid is None and record.scope.cluster_uid is None
    assert record.confidence is None
    assert record.valid_from is record.valid_until is record.collected_at is None
    assert record.observed_at == TIME.replace(microsecond=700326)
    assert record.assertion == "PRESENT" and record.coverage == "PARTIAL"
    assert report.exploitability == "INCONCLUSIVE"


def test_report_unavailable_capabilities(tmp_path: Path) -> None:
    from kimera.container.integrations.tetragon import read_export

    unavailable: list[tuple[dict[str, object], str]] = [
        ({"installed": False}, "not_installed"),
        ({"version": "1.4.0"}, "unsupported_version"),
        ({"kernel_release": "4.18.99"}, "unsupported_kernel"),
        ({"btf": False}, "missing_btf"),
        ({"required_features": False}, "missing_features"),
        ({"enabled_families": []}, "family_disabled"),
    ]
    for fields, reason in unavailable:
        result = read_export(EXPORT, _request(), _capabilities(**fields))
        assert result.capability.status == "UNAVAILABLE" and reason in result.capability.gaps
        assert not result.events
        assert [(o.assertion, o.coverage) for o in result.observations] == [
            ("UNKNOWN", "UNAVAILABLE")
        ]
    missing = read_export(tmp_path / "absent", _request(max_reopens=0), _capabilities())
    assert missing.capability.status == "UNAVAILABLE" and "source_unavailable" in missing.gaps
    unknown = read_export(EXPORT, _request())
    assert unknown.capability.status == "INCONCLUSIVE" and unknown.events == (NATIVE,)
    for name in ("installation", "version", "kernel", "btf", "features", "families"):
        assert f"unknown_{name}" in unknown.capability.gaps
    for source in ({"node": "elsewhere"}, {"environment": "elsewhere"}):
        mismatched = read_export(EXPORT, _request(), _capabilities(**source))
        assert mismatched.capability.status != "AVAILABLE"
        assert "capability_scope_mismatch" in mismatched.capability.gaps


def test_bound_reads_and_recover_from_interruption(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from kimera.container.integrations.tetragon import read_export, reader

    path = tmp_path / "events.jsonl"
    line = EXPORT.read_bytes()
    later = (
        json.dumps(
            NATIVE | {"time": "2023-10-06T22:03:57.700326679Z"}, separators=(",", ":")
        ).encode()
        + b"\n"
    )
    path.write_bytes(b"not-json\n" + b"x" * 3000 + b"\n" + line + b'{"')
    pauses: list[float] = []

    def rotate(delay: float) -> None:
        pauses.append(delay)
        path.rename(tmp_path / "previous.jsonl")
        path.write_bytes(line + later)

    monkeypatch.setattr(reader.time, "sleep", rotate)
    result = read_export(path, _request(max_record_bytes=2048, max_reopens=1), _capabilities())
    assert [row["time"] for row in result.events] == [
        NATIVE["time"],
        "2023-10-06T22:03:57.700326679Z",
    ]
    assert {"invalid_record", "oversized_record", "partial_record", "export_rotated"} <= set(
        result.gaps
    )
    assert len(pauses) == 1 and 0 < pauses[0] <= 1
    assert [o.assertion for o in result.observations] == ["PRESENT", "PRESENT", "UNKNOWN"]
    path.write_bytes(line + later)
    limited = read_export(path, _request(max_per_second=1), _capabilities())
    assert limited.events == (NATIVE,) and "rate_limit" in limited.gaps


def test_honor_observation_scope(tmp_path: Path) -> None:
    from kimera.container.integrations.tetragon import read_export

    request = _request(
        cluster_name="cluster-a",
        namespace="default",
        pod="xwing",
        workload="xwing",
        container="spaceship",
        start=TIME.replace(microsecond=700326),
        end=TIME.replace(microsecond=700327),
    )
    native = NATIVE | {"cluster_name": "cluster-a"}
    process = native["process_exec"]["process"]
    pod = process["pod"]
    rows = [
        native | {"time": "2023-10-06T22:03:57.700325999Z"},
        native | {"time": "2023-10-06T22:03:57.700326000Z"},
        native | {"time": "2023-10-06T22:03:57.700326999Z"},
        native | {"time": "2023-10-06T22:03:57.700327000Z"},
        native | {"node_name": "elsewhere"},
        native | {"cluster_name": "cluster-b"},
        {k: v for k, v in NATIVE.items() if k != "process_exec"}
        | {"process_exit": {"process": process}},
    ]
    for delta in (
        {"namespace": "other"},
        {"name": "other"},
        {"workload": "other"},
        {"container": {"name": "other"}},
    ):
        rows.append(native | {"process_exec": {"process": process | {"pod": pod | delta}}})
    path = tmp_path / "rows.jsonl"
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    result = read_export(path, request, _capabilities(cluster_name="cluster-a"))
    assert result.events == tuple(rows[1:3])
    report = assess_multi_provider(as_of=TIME, observations=result.observations)
    assert len(report.observations) == 2 and report.availability == "PARTIAL"
    empty = read_export(path, _request(workload="missing"))
    assert not empty.events and [(o.assertion, o.coverage) for o in empty.observations] == [
        ("UNKNOWN", "PARTIAL")
    ]


def test_missing_event_time_is_not_process_start_time() -> None:
    from kimera.container.integrations.tetragon import read_export

    start = datetime(2022, 10, 18, 3, 16, tzinfo=UTC)
    path = FIXTURES / "upstream-events.jsonl"
    _, timed = (json.loads(row) for row in path.read_bytes().splitlines())
    result = read_export(
        path, _request(node="my-node", start=start, end=start + timedelta(minutes=1))
    )
    assert result.events == (timed,) and "invalid_record" in result.gaps
    assert "workload" not in timed["process_exec"]["process"]["pod"]
    assert all(o.confidence is None for o in result.observations)


@pytest.mark.parametrize(
    "size_delta,accepted,gap",
    [
        (0, True, None),
        (-1, False, "oversized_record"),
        (1, True, None),
    ],
)
def test_record_limit_includes_newline(size_delta: int, accepted: bool, gap: str | None) -> None:
    from kimera.container.integrations.tetragon import read_export

    result = read_export(
        EXPORT, _request(max_record_bytes=EXPORT.stat().st_size + size_delta), _capabilities()
    )
    assert bool(result.events) == accepted
    assert result.gaps == (() if gap is None else (gap,))


def test_byte_and_record_budgets_include_nonmatching_input(tmp_path: Path) -> None:
    from kimera.container.integrations.tetragon import read_export

    line = EXPORT.read_bytes()
    path = tmp_path / "rows.jsonl"
    path.write_bytes(line)
    assert read_export(path, _request(max_bytes=len(line)), _capabilities()).gaps == ()
    partial = read_export(path, _request(max_bytes=len(line) - 1), _capabilities())
    assert not partial.events and "byte_limit" in partial.gaps
    path.write_bytes(b"{}\n" + line + line)
    short = read_export(path, _request(max_records=1), _capabilities())
    assert short.gaps == ("invalid_record", "record_limit") and not short.events
    path.write_bytes(b"X" * 50_000 + b"\n" + line)
    oversized = read_export(path, _request(max_record_bytes=len(line)), _capabilities())
    assert oversized.events == (NATIVE,) and oversized.gaps == ("oversized_record",)


def test_partial_line_reopen_truncation_and_backoff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from kimera.container.integrations.tetragon import read_export, reader

    line = EXPORT.read_bytes()
    path = tmp_path / "rows.jsonl"
    path.write_bytes(line[:-5])
    pauses: list[float] = []

    def finish(delay: float) -> None:
        pauses.append(delay)
        if len(pauses) == 2:
            with path.open("ab") as stream:
                stream.write(line[-5:])

    monkeypatch.setattr(reader.time, "sleep", finish)
    result = read_export(path, _request(max_reopens=2, backoff_ms=10), _capabilities())
    assert pauses == [0.01, 0.02] and result.events == (NATIVE,)
    assert result.gaps == ("partial_record",)
    path.write_bytes(line + line[:-2])
    monkeypatch.setattr(reader.time, "sleep", lambda _: path.write_bytes(line))
    truncated = read_export(path, _request(max_reopens=1), _capabilities())
    assert truncated.events == (NATIVE,) and truncated.gaps == ("export_rotated", "partial_record")
    path.write_bytes(line[:-2])
    pauses.clear()
    monkeypatch.setattr(reader.time, "sleep", pauses.append)
    ended = read_export(path, _request(max_reopens=4, backoff_ms=250), _capabilities())
    assert ended.gaps == ("partial_record",) and not ended.events
    assert pauses == [0.25, 0.5, 1, 1]


def test_probe_reads_no_events_and_rejects_nonfiles(tmp_path: Path) -> None:
    from kimera.container.integrations.tetragon import probe_export, read_export

    regular = tmp_path / "invalid.jsonl"
    regular.write_bytes(b"not-json")
    assert (
        probe_export(regular, _request(), _capabilities())
        == read_export(EXPORT, _request(), _capabilities()).capability
    )
    assert probe_export(regular, _request(), _capabilities(kernel_release="unspecified")).gaps == (
        "unknown_kernel",
    )
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    for path in (pipe, tmp_path, tmp_path / "missing"):
        assert probe_export(path, _request(), _capabilities()).status == "UNAVAILABLE"


@pytest.mark.parametrize(
    "fields",
    [
        {"max_bytes": True},
        {"max_per_second": 0},
        {"max_records": 10_001},
        {"max_record_bytes": 1_048_577},
        {"max_bytes": 16 * 1024**2 + 1},
        {"max_reopens": 5},
        {"backoff_ms": 251},
        {"node": "x" * 257},
        {"workload": " "},
        {"start": TIME.replace(tzinfo=None)},
        {"end": TIME},
        {"end": TIME + timedelta(days=32)},
        {"family": "rate_limit_info"},
    ],
)
def test_invalid_scope_or_budget_fails_before_io(fields: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        _request(**fields)


def test_invalid_native_envelopes_do_not_hide_later_evidence(tmp_path: Path) -> None:
    from kimera.container.integrations.tetragon import read_export

    path = tmp_path / "records.jsonl"
    line = EXPORT.read_bytes()
    ambiguous = NATIVE | {"process_exit": NATIVE["process_exec"]}
    no_id = NATIVE | {"process_exec": {"parent": NATIVE["process_exec"]["parent"], "process": {}}}
    throttle = {
        "node_name": NODE,
        "time": NATIVE["time"],
        "rate_limit_info": {"number_of_dropped_process_events": "2"},
    }
    path.write_bytes(
        line.replace(b'"pid":52699', b'"pid":10,"pid":52699')
        + b"[" * 1100
        + b"]" * 1100
        + b"\n\xff\n"
        + b"\n".join(json.dumps(row).encode() for row in (ambiguous, no_id, throttle))
        + b"\n"
        + line
    )
    result = read_export(path, _request(), _capabilities())
    assert result.events == (no_id, NATIVE)
    assert result.gaps == ("invalid_record", "missing_exec_id", "producer_rate_limit")
    assert [o.assertion for o in result.observations] == ["PRESENT", "UNKNOWN"]


def test_missing_process_is_not_replaced_with_parent(tmp_path: Path) -> None:
    from kimera.container.integrations.tetragon import read_export

    native = NATIVE | {"process_exec": {"parent": NATIVE["process_exec"]["parent"]}}
    path = tmp_path / "parent.jsonl"
    path.write_text(json.dumps(native) + "\n")
    unfiltered = read_export(path, _request(), _capabilities())
    assert unfiltered.events == (native,) and unfiltered.gaps == ("missing_exec_id",)
    assert [o.assertion for o in unfiltered.observations] == ["UNKNOWN"]
    scoped = read_export(path, _request(pod="xwing"), _capabilities())
    assert not scoped.events and scoped.gaps == ("missing_scope",)


@pytest.mark.parametrize(
    "case,health,coverage",
    [
        ("supported", "healthy", "available"),
        ("incomplete", "degraded", "unavailable"),
        ("unavailable", "unavailable", "unavailable"),
    ],
)
def test_negotiate_scoped_runtime_capability(case: str, health: str, coverage: str) -> None:
    from kimera.container.integrations.tetragon import probe_export
    from kimera.domain.provider_capabilities import (
        CapabilityRequest,
        EvidenceKind,
        ProviderRegistry,
    )

    facts = None if case == "incomplete" else _capabilities(installed=case == "supported")
    probe = probe_export(EXPORT, _request(), facts)
    declared = probe.descriptor
    assert declared.health == health and declared.version == "tetragon-json-schema/1.3.0"
    assert probe.evidence == facts
    if case == "incomplete":
        assert "unknown_version" in probe.gaps
    registry = ProviderRegistry([declared])
    required = CapabilityRequest(
        source="tetragon", environment="demo", required=frozenset({EvidenceKind.RUNTIME_EVENTS})
    )
    match = registry.negotiate(required)
    assert match.coverage == coverage and match.provider == declared
    expected = frozenset({EvidenceKind.RUNTIME_EVENTS}) if case == "supported" else frozenset()
    assert match.available == declared.capabilities == expected
    assert match.missing_required == required.required - expected
