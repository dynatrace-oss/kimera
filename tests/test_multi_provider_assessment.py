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
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx2
import pytest

from kimera.container.assessment.finding_evidence import assess_findings
from kimera.container.integrations.dynatrace.evidence_provider import (
    EvidenceRequest,
    EvidenceResult,
)
from kimera.container.integrations.dynatrace.evidence_query import Family
from tests.test_dynatrace_evidence_provider import MAPPING, WIRE, Wire, _read
from tests.test_finding_evidence import CUTOFF, CVE, _epss, _kev, _ledger, _report

if TYPE_CHECKING:
    from kimera.container.assessment.multi_provider import DynatraceRead, Observation

FIXTURES = Path(__file__).parent / "fixtures" / "multi_provider_assessment"
CONFLICT = json.loads((FIXTURES / "conflict.json").read_bytes())
STALE = json.loads((FIXTURES / "stale.json").read_bytes())
NOW = datetime.fromisoformat(STALE["as_of"])


@pytest.fixture
def transport(monkeypatch: pytest.MonkeyPatch) -> Wire:
    wire = Wire()

    async def respond(_: httpx2.AsyncHTTPTransport, request: httpx2.Request) -> httpx2.Response:
        return await wire.respond(request)

    monkeypatch.setattr(httpx2.AsyncHTTPTransport, "handle_async_request", respond)
    return wire


def _observation(index: int, **overrides: object) -> Observation:
    from kimera.container.assessment.multi_provider import Observation

    base = {k: v for k, v in CONFLICT.items() if k != "records"}
    return Observation.model_validate(base | CONFLICT["records"][index] | overrides)


def _capture(wire: Wire, family: Family, result: EvidenceResult | None = None) -> DynatraceRead:
    from kimera.container.assessment.multi_provider import DynatraceRead, Scope

    request = EvidenceRequest.model_validate(wire.request(family=family))
    scope: dict[str, object] = {
        "target": MAPPING["observation"]["ref"],
        "bucket": "payments_evidence",
    }
    if family in ("runtime_events", "logs", "traces"):
        scope.update(cluster_uid="cluster-uid-east", namespace="payments", pod_uid="pod-uid-blue")
    if family in ("logs", "traces"):
        scope["container_name"] = "api"
    return DynatraceRead(
        scope=Scope.model_validate(scope),
        request=request,
        result=result if result is not None else _read(wire.config(), request),
        observed_at=wire.now,
    )


def _rows(wire: Wire, *records: dict[str, Any]) -> None:
    wire.result = {"content": [{"type": "text", "text": json.dumps(list(records))}]}


def _finding(wire: Wire) -> dict[str, Any]:
    return {
        "event.type": "VULNERABILITY_FINDING",
        "event.id": "event-27",
        "dt.source_entity": "e17",
        "vulnerability.id": CVE,
        "timestamp": wire.start.isoformat(),
    }


def test_preserve_independent_signals(transport: Wire) -> None:
    from kimera.container.assessment.multi_provider import assess_multi_provider

    report = _report(CVE)
    image = assess_findings(report, [_ledger()], _kev(report), as_of=CUTOFF)
    _rows(transport, _finding(transport))
    vulnerabilities = _capture(transport, "vulnerability_findings")
    _rows(transport)
    events = _capture(transport, "runtime_events")
    artifact = _observation(0)
    result = assess_multi_provider(
        as_of=transport.now,
        image=image,
        reads=iter([vulnerabilities, events]),
        observations=[artifact],
    )
    assert result.image == image and image.findings[0].matches
    assert result.exploitability == "INCONCLUSIVE"
    scan, finding, empty, use = result.observations
    assert (scan.claim, scan.subject, scan.ref.native_id) == (
        "image_presence",
        CVE,
        image.findings[0].source_pointer,
    )
    assert (finding.claim, finding.assertion, finding.subject, finding.ref.native_id) == (
        "vulnerability_finding",
        "PRESENT",
        CVE,
        "event-27",
    )
    assert vulnerabilities.scope is not None
    assert (
        finding.scope.target == vulnerabilities.scope.target
        and finding.observed_at == transport.start
    )
    assert (empty.claim, empty.assertion, empty.subject) == (
        "query_records",
        "NOT_OBSERVED",
        "runtime_events",
    )
    assert (empty.scope.start, empty.scope.end, empty.scope.pod_uid) == (
        transport.start,
        transport.end,
        "pod-uid-blue",
    )
    assert use == artifact and [o.ref.source for o in result.observations] == [
        "trivy",
        "dynatrace",
        "dynatrace",
        "loader",
    ]


def test_accept_independent_sources_and_missing_confidence(transport: Wire) -> None:
    from kimera.container.assessment.multi_provider import assess_multi_provider

    report = _report(CVE)
    image = assess_findings(
        report, [_ledger()], _kev(report), as_of=CUTOFF, epss=_epss(report, f"{CVE},0.81,0.96\n")
    )
    alone = assess_multi_provider(as_of=CUTOFF, image=image)
    assert alone.image == image and alone.image.findings[0].epss_score is not None
    assert [o.confidence for o in alone.observations] == [None]
    assert alone.observations[0].observed_at is None and not alone.current_indices
    assert alone.freshness == ("UNKNOWN",)
    empty_scan = _report()
    empty_image = assess_findings(empty_scan, (), _kev(empty_scan), as_of=CUTOFF)
    supplied = assess_multi_provider(as_of=CUTOFF, image=empty_image)
    assert supplied.availability == "AVAILABLE" and supplied.image == empty_image
    assert not supplied.observations and supplied.exploitability == "INCONCLUSIVE"
    signals = [_observation(0), _observation(1)]
    independent = assess_multi_provider(as_of=NOW, observations=iter(signals))
    assert independent.image is None and list(independent.observations) == signals
    assert [o.confidence for o in independent.observations] == [None, 0]
    _rows(transport, _finding(transport))
    native = assess_multi_provider(
        as_of=transport.now, reads=[_capture(transport, "vulnerability_findings")]
    )
    assert native.image is None and [(o.subject, o.confidence) for o in native.observations] == [
        (CVE, None)
    ]
    blank = assess_multi_provider(as_of=NOW)
    assert blank.availability == "UNAVAILABLE" and not blank.observations and not blank.reads
    with pytest.raises(ValueError):
        assess_multi_provider(as_of=NOW.replace(tzinfo=None))


def test_distinguish_empty_reads_from_coverage_gaps(transport: Wire) -> None:
    from kimera.container.assessment.multi_provider import DynatraceRead, assess_multi_provider

    for variant, coverage, reason in (
        ("explicit-empty", "NOT_OBSERVED", "completed"),
        ("forbidden", "UNAVAILABLE", "http_403"),
        ("tool-error", "UNAVAILABLE", "gateway_error"),
        ("invalid-json", "UNAVAILABLE", "invalid_response"),
        ("notice", "PARTIAL", "backend_partial"),
    ):
        transport.result = WIRE["responses"][variant]
        captured = _capture(transport, "runtime_events")
        result = assess_multi_provider(as_of=transport.now, reads=[captured])
        (read,) = result.reads
        assert read.coverage == coverage and read.read.result.reason == reason
        assert read.read.request == captured.request and read.read.observed_at == transport.now
        assert [o.assertion for o in result.observations] == (
            ["NOT_OBSERVED"] if variant == "explicit-empty" else []
        )
        assert not result.current_indices
    event = _finding(transport)
    _rows(transport, *(event | {"event.id": str(i)} for i in range(4)))
    partial = _capture(transport, "vulnerability_findings")
    for status, why, cover in (
        ("deadline", "local_deadline", "UNAVAILABLE"),
        ("truncated", "byte_limit", "PARTIAL"),
    ):
        gap = _capture(
            transport, "logs", EvidenceResult.model_validate({"status": status, "reason": why})
        )
        result = assess_multi_provider(as_of=transport.now, reads=(gap, partial))
        assert [r.coverage for r in result.reads] == [cover, "PARTIAL"]
        assert result.reads[0].read == gap and gap.observed_at == transport.now
        assert [(o.ref.native_id, o.coverage) for o in result.observations] == [
            (str(i), "PARTIAL") for i in range(4)
        ]
    denied = EvidenceRequest.model_validate(transport.request(start=transport.end))
    failed = DynatraceRead(
        request=denied, result=_read(transport.config(), denied), observed_at=transport.now
    )
    unbound = assess_multi_provider(as_of=transport.now, reads=[failed])
    assert unbound.reads[0].read == failed and failed.scope is None
    assert failed.result.reason == "interval_not_granted" and unbound.availability == "UNAVAILABLE"


def test_keep_provider_evidence_within_its_subject(transport: Wire) -> None:
    from kimera.container.assessment.multi_provider import assess_multi_provider

    finding = _finding(transport)
    for rows, expected in (
        ([finding | {"vulnerability.id": "DTV-other"}, {"opaque": CVE}], ["DTV-other"]),
        (
            [
                finding | {"dt.source_entity": "elsewhere"},
                finding | {"timestamp": transport.end.isoformat()},
            ],
            [],
        ),
        (
            [
                {k: v for k, v in finding.items() if k != "event.id"},
                finding | {"event.type": "OTHER"},
            ],
            [],
        ),
    ):
        _rows(transport, *rows)
        captured = _capture(transport, "vulnerability_findings")
        result = assess_multi_provider(as_of=transport.now, reads=[captured])
        assert [o.subject for o in result.observations] == expected
        assert result.reads[0].read.result.evidence is not None
        assert result.reads[0].read.result.evidence.records == rows
        assert len(result.reads[0].unmapped_rows) == len(rows) - len(expected)
    state = {
        "event.type": "VULNERABILITY_STATE_REPORT_EVENT",
        "event.level": "ENTITY",
        "affected_entity.id": "e17",
        "event.id": "state-9",
        "timestamp": transport.start.isoformat(),
        "vulnerability.id": "SECURITY_PROBLEM-42",
        "vulnerability.references.cve": [CVE],
    }
    _rows(
        transport,
        state | {"vulnerability.resolution.status": "OPEN"},
        state | {"vulnerability.resolution.status": "RESOLVED"},
    )
    assessed = assess_multi_provider(
        as_of=transport.now, reads=[_capture(transport, "vulnerability_findings")]
    )
    assert [(o.subject, o.assertion) for o in assessed.observations] == [
        ("SECURITY_PROBLEM-42", "PRESENT")
    ]
    assert assessed.reads[0].unmapped_rows == (1,)
    snapshot = {k: v for k, v in state.items() if k != "event.id"}
    _rows(
        transport,
        snapshot | {"event.status": "OPEN"},
        snapshot | {"event.status": "RESOLVED", "vulnerability.resolution.status": "OPEN"},
    )
    replay = assess_multi_provider(
        as_of=transport.now, reads=[_capture(transport, "vulnerability_findings")]
    )
    (native_state,) = replay.observations
    assert (native_state.ref.kind, native_state.ref.native_id) == (
        "vulnerability.id",
        "SECURITY_PROBLEM-42",
    )
    assert replay.reads[0].unmapped_rows == (1,)
    runtime = {
        "event.id": "k8s-12",
        "timestamp": int(transport.start.timestamp()) * 1_000_000_000 + 123,
        "event.provider": "KUBERNETES_EVENT",
        "k8s.cluster.uid": "cluster-uid-east",
        "k8s.namespace.name": "payments",
        "k8s.pod.uid": "pod-uid-blue",
    }
    _rows(
        transport,
        runtime,
        runtime | {"k8s.pod.uid": "sibling"},
        runtime | {"event.provider": "other"},
    )
    events = assess_multi_provider(
        as_of=transport.now, reads=[_capture(transport, "runtime_events")]
    )
    (event,) = events.observations
    assert (event.subject, event.scope.target.kind, event.ref.native_id) == (
        "runtime_events",
        "k8s.pod.uid",
        "k8s-12",
    )
    assert events.reads[0].unmapped_rows == (1, 2)
    assert events.reads[0].read.result.evidence is not None
    assert events.reads[0].read.result.evidence.records[0]["timestamp"] == runtime["timestamp"]
    _rows(transport)
    for family in ("problems", "traces"):
        request = EvidenceRequest.model_validate(transport.request(family=family))
        captured = _capture(transport, request.family)
        empty_result = assess_multi_provider(as_of=transport.now, reads=[captured])
        assert [(o.subject, o.assertion) for o in empty_result.observations] == [
            (family, "NOT_OBSERVED")
        ]
    _rows(transport, finding)
    logs = _capture(transport, "logs")
    assert not assess_multi_provider(as_of=transport.now, reads=[logs]).observations
    assert logs.scope is not None
    for updates in (
        {"request": logs.request.model_copy(update={"family": "vulnerability_findings"})},
        {
            "request": logs.request.model_copy(
                update={"start": transport.start - timedelta(seconds=1)}
            )
        },
        {"request": logs.request.model_copy(update={"environment": "tenant-west"})},
        {"request": EvidenceRequest.model_validate(transport.request(limits={"max_bytes": 1}))},
        {
            "request": EvidenceRequest.model_validate(
                transport.request(limits={"max_elapsed_ms": 0})
            )
        },
        {"scope": logs.scope.model_copy(update={"pod_uid": "other"})},
        {
            "scope": logs.scope.model_copy(
                update={"target": logs.scope.target.model_copy(update={"native_id": "other"})}
            )
        },
    ):
        with pytest.raises(ValueError):
            assess_multi_provider(as_of=transport.now, reads=[logs.model_copy(update=updates)])


def test_report_conflicts_without_replacing_evidence() -> None:
    from kimera.container.assessment.multi_provider import assess_multi_provider

    yes, no = _observation(0), _observation(1)
    other_scope = no.scope.model_dump()
    no_evidence = _observation(1, assertion="NOT_OBSERVED")
    signals = [
        yes,
        no,
        _observation(1, subject="other.so"),
        _observation(1, claim="vulnerability_finding"),
        _observation(
            1, scope=other_scope | {"target": other_scope["target"] | {"environment": "other"}}
        ),
        _observation(1, scope=other_scope | {"end": "2026-10-28T08:59:59Z"}),
        no_evidence,
    ]
    result = assess_multi_provider(as_of=NOW, observations=signals)
    assert result.observations == tuple(signals) and result.current_indices == tuple(
        range(len(signals))
    )
    (conflict,) = result.conflicts
    assert conflict.present == (0,) and conflict.absent == (1,)
    assert result.exploitability == "INCONCLUSIVE"


def test_preserve_stale_observations_outside_the_current_conclusion() -> None:
    from kimera.container.assessment.multi_provider import assess_multi_provider

    present = _observation(0, valid_from=NOW, observed_at=NOW)
    stale = [_observation(1, **fields) for fields in STALE["variants"]]
    signals = [present, *stale]
    result = assess_multi_provider(as_of=NOW, observations=signals)
    assert result.current_indices == (0,) and not result.conflicts
    assert result.freshness == ("CURRENT", "EXPIRED", "NOT_YET_VALID", "NOT_YET_OBSERVED")
    assert result.observations == tuple(signals)
    assert result.observations[1].valid_until == NOW and result.observations[
        3
    ].observed_at == NOW + timedelta(microseconds=1)
