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

import asyncio
import hashlib
import json
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx2
import pytest
from pydantic import ValidationError

if TYPE_CHECKING:
    from kimera.container.integrations.dynatrace.evidence_provider import EvidenceResult

FILES = Path(__file__).parent / "fixtures" / "dynatrace"
WIRE = json.loads((FILES / "evidence.json").read_bytes())
MAPPING = json.loads((FILES / "entity_mapping.json").read_bytes())
FAMILIES = ("vulnerability_findings", "runtime_events", "problems", "logs", "traces")
TOKEN: str = WIRE["bearer"]
LIMITS = {"max_elapsed_ms": 4000, "max_lookback_seconds": 300, "max_bytes": 10000, "max_rows": 6}
DESCRIPTOR = {
    "source": "dynatrace",
    "environment": "tenant-east",
    "version": "8",
    "health": "healthy",
    "capabilities": FAMILIES,
    "limits": {"max_rows": 4, "max_lookback_seconds": 60},
}


def _pin(schema: object) -> str:
    return hashlib.sha256(
        json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()


class Wire:
    def __init__(self) -> None:
        self.now = datetime.now(UTC).replace(microsecond=0)
        self.start = self.now - timedelta(seconds=20)
        self.end = self.now - timedelta(seconds=10)
        self.observation: dict[str, Any] = MAPPING["observation"] | {
            "valid_from": self.start,
            "valid_until": None,
            "observed_at": self.end,
        }
        self.tools = [{"name": "execute-dql", "inputSchema": WIRE["schema"]}]
        self.server = WIRE["server"].copy()
        self.list_extra: dict[str, object] = {}
        self.result = WIRE["responses"]["native"]
        self.methods: list[str] = []
        self.queries: list[dict[str, Any]] = []
        self.delay = ""
        self.http_status = 200

    def config(self, **changes: object) -> dict[str, object]:
        return {
            "origin": "https://fixture.invalid",
            "bearer": TOKEN,
            "server_name": WIRE["server"]["name"],
            "server_build": WIRE["server"]["version"],
            "schema_sha256": _pin(WIRE["schema"]),
            "descriptor": DESCRIPTOR,
            "bucket": "payments_evidence",
            "families": FAMILIES,
            "limits": LIMITS,
            "scan_limit_gbytes": 1,
            "cluster_uid": "cluster-uid-east",
            "workload": MAPPING["workload"] | {"observed_at": self.end},
            "observations": [self.observation],
        } | changes

    def request(self, **changes: object) -> dict[str, object]:
        return {
            "family": "logs",
            "start": self.start,
            "end": self.end,
            "environment": "tenant-east",
        } | changes

    async def respond(self, request: httpx2.Request) -> httpx2.Response:
        assert (
            str(request.url)
            == "https://fixture.invalid/platform-reserved/mcp-gateway/v0.1/servers/dynatrace-mcp/mcp"
        )
        assert request.headers["authorization"] == f"Bearer {TOKEN}"
        rpc = json.loads(await request.aread())
        method = rpc["method"]
        self.methods.append(method)
        if method == self.delay:
            await asyncio.sleep(3)
        if method == "initialize":
            result = {
                "protocolVersion": rpc["params"]["protocolVersion"],
                "capabilities": {"tools": {}},
                "serverInfo": self.server,
            }
        elif method == "notifications/initialized":
            return httpx2.Response(202)
        elif method == "tools/list":
            result = {"tools": self.tools} | self.list_extra
        elif method == "tools/call":
            self.queries.append(rpc["params"])
            if self.http_status != 200:
                return httpx2.Response(self.http_status, text=f"gateway diagnostics {TOKEN}")
            result = self.result
        else:
            raise AssertionError(f"unexpected method: {method}")
        return httpx2.Response(200, json={"jsonrpc": "2.0", "id": rpc["id"], "result": result})


@pytest.fixture
def wire(monkeypatch: pytest.MonkeyPatch) -> Wire:
    gateway = Wire()

    async def respond(_: httpx2.AsyncHTTPTransport, request: httpx2.Request) -> httpx2.Response:
        return await gateway.respond(request)

    monkeypatch.setattr(httpx2.AsyncHTTPTransport, "handle_async_request", respond)
    return gateway


def _read(config: dict[str, object], request: object) -> EvidenceResult:
    from kimera.container.integrations.dynatrace.evidence_provider import (
        EvidenceDeployment,
        read_evidence,
    )

    return asyncio.run(read_evidence(EvidenceDeployment.model_validate(config), request))


def test_scoped_evidence_families(wire: Wire) -> None:
    tables = ("security.events", "events", "dt.davis.problems", "logs", "spans")
    for family, table in zip(FAMILIES, tables, strict=True):
        result = _read(wire.config(), wire.request(family=family))
        assert result.status == "ok" and result.evidence is not None, result
        call = wire.queries[-1]
        assert call["name"] == "execute-dql"
        query = result.evidence.query
        assert call["arguments"] == {"dqlQueryString": query}
        assert query.startswith(f'fetch {table}, bucket:{{"payments_evidence"}}, timeframe:')
        assert (
            f'"{wire.start.isoformat().replace("+00:00", "Z")}/{wire.end.isoformat().replace("+00:00", "Z")}"'
            in query
        )
        assert "scanLimitGBytes:1" in query and query.endswith("| limit 4")
        if table in ("logs", "spans", "events"):
            for predicate in (
                'k8s.cluster.uid == "cluster-uid-east"',
                'k8s.namespace.name == "payments"',
                'k8s.pod.uid == "pod-uid-blue"',
            ):
                assert predicate in query
            if table == "events":
                assert 'event.provider == "KUBERNETES_EVENT"' in query
            else:
                assert 'k8s.container.name == "api"' in query
        elif table == "security.events":
            assert (
                'affected_entity.id == "e17"' in query
                and '"VULNERABILITY_STATE_REPORT_EVENT"' in query
            )
        else:
            assert 'in("e17", affected_entity_ids)' in query
        assert (
            result.evidence.entity.native_id == "e17"
            and result.evidence.bucket == "payments_evidence"
        )
        assert result.evidence.records == [
            {"trace.id": "001", "future": {"records": [], "errors": ["application error"]}}
        ]
        assert result.evidence.metadata == [{"grail": {"queryId": "q19"}, "scannedRecords": 12}]
    assert len(wire.queries) == len(tables)


def test_rejected_requests_do_not_execute(wire: Wire) -> None:
    middle = wire.start + (wire.end - wire.start) / 2
    overlap = wire.observation | {
        "valid_from": middle,
        "valid_until": wire.end,
        "ref": wire.observation["ref"] | {"native_id": "other"},
    }
    for request in (
        "fetch logs",
        wire.request(query="fetch logs"),
        wire.request(family="query"),
        wire.request(bucket="*"),
        wire.request(origin="https://else.invalid"),
        wire.request(environment="tenant-west"),
        wire.request(start=wire.now - timedelta(seconds=61)),
        wire.request(end=wire.now + timedelta(days=1)),
        wire.request(start=wire.end),
        wire.request(start="2026-01-08"),
        wire.request(limits={"max_rows": 0}),
        wire.request(selected=wire.observation["ref"]),
        wire.request(family="logs | fetch security.events"),
    ):
        assert _read(wire.config(), request).status in {"invalid", "denied"}
    denied: tuple[dict[str, object], ...] = (
        {"observations": []},
        {"observations": [wire.observation | {"pod_uid": None}]},
        {
            "observations": [
                wire.observation,
                wire.observation | {"ref": wire.observation["ref"] | {"native_id": "other"}},
            ]
        },
        {"observations": [wire.observation, overlap]},
        {"observations": [wire.observation, overlap | {"container_name": None}]},
        {
            "observations": [
                wire.observation | {"valid_until": middle},
                wire.observation | {"valid_from": middle + timedelta(microseconds=1)},
            ]
        },
        {"families": ["problems"]},
        {"descriptor": DESCRIPTOR | {"capabilities": ["query"]}},
        {"descriptor": DESCRIPTOR | {"limits": {"max_bytes": 0}}},
        {"descriptor": DESCRIPTOR | {"health": "unavailable"}},
    )
    for changes in denied:
        assert _read(wire.config(**changes), wire.request()).status in {"denied", "unavailable"}
    invalid: tuple[dict[str, object], ...] = (
        {"bucket": "*"},
        {"bucket": "pay?ments"},
        {"cluster_uid": 'east" | fetch logs'},
        {"origin": "http://fixture.invalid"},
        {"origin": "https://user@fixture.invalid"},
        {"origin": "https://fixture.invalid/path"},
        {"bearer": "abc\r\nOther: header"},
        {"scan_limit_gbytes": 0},
        {"server_build": ""},
        {"schema_sha256": "unknown"},
        {"limits": {"max_rows": 4}},
    )
    for changes in invalid:
        with pytest.raises(ValidationError):
            _read(wire.config(**changes), wire.request())
    assert not wire.methods
    adjacent = [
        wire.observation | {"valid_until": middle},
        wire.observation | {"valid_from": middle},
        overlap | {"namespace": "elsewhere"},
    ]
    assert (
        _read(wire.config(observations=adjacent, bucket="payments-east"), wire.request()).status
        == "ok"
    )


def test_only_reviewed_tools_receive_queries(wire: Wire) -> None:
    from kimera.container.integrations.dynatrace.evidence_provider import EvidenceDeployment

    for key in ("server_name", "server_build", "schema_sha256"):
        config = wire.config()
        del config[key]
        with pytest.raises(ValidationError):
            EvidenceDeployment.model_validate(config)
    for changes in (
        {"server_build": "other"},
        {"server_name": "other"},
        {"schema_sha256": "b" * 64},
    ):
        assert _read(wire.config(**changes), wire.request()).status == "denied"
    original = wire.tools[0]
    for tools in ([], [original | {"name": "raw-query"}], [original, original]):
        wire.tools = tools
        assert _read(wire.config(), wire.request()).status == "denied"
    for schema in (
        {"type": "object"},
        WIRE["schema"] | {"required": ["dqlQueryString", "extra"]},
        WIRE["schema"] | {"required": []},
        WIRE["schema"] | {"properties": {"dqlQueryString": {"type": "number"}}},
    ):
        wire.tools = [original | {"inputSchema": schema}]
        assert _read(wire.config(schema_sha256=_pin(schema)), wire.request()).status == "denied"
    wire.tools = [original]
    wire.list_extra = {"nextCursor": "more"}
    assert _read(wire.config(), wire.request()).status == "denied"
    assert not wire.queries


def test_budgets_hold_across_retrieval(wire: Wire) -> None:
    wire.result = {"content": [{"type": "text", "text": json.dumps([{"n": "€"}] * 5)}]}
    result = _read(wire.config(), wire.request(limits={"max_rows": 2}))
    assert (
        result.status == "truncated"
        and result.reason == "row_limit"
        and result.evidence is not None
    )
    assert result.evidence.records == [{"n": "€"}] * 2 and result.evidence.query.endswith(
        "| limit 2"
    )
    wire.result = WIRE["responses"]["native"]
    result = _read(wire.config(), wire.request())
    assert result.evidence is not None
    size = len(result.evidence.model_dump_json().encode())
    for cap, status in ((size + 1, "ok"), (size, "ok"), (size - 1, "truncated"), (1, "truncated")):
        result = _read(
            wire.config(descriptor=DESCRIPTOR | {"limits": {"max_rows": 4, "max_bytes": cap}}),
            wire.request(),
        )
        assert result.status == status
        assert result.evidence is None or len(result.evidence.model_dump_json().encode()) <= cap
    wire.result = {
        "content": [
            {"type": "text", "text": 'Query metadata:\n{"nested":"' + ("x" * 10000) + '"}'},
            {"type": "text", "text": "[]"},
        ]
    }
    result = _read(wire.config(), wire.request())
    assert result.status == "truncated" and result.reason == "byte_limit"
    for phase in ("initialize", "tools/list", "tools/call"):
        wire.delay = phase
        calls = len(wire.queries)
        result = _read(
            wire.config(descriptor=DESCRIPTOR | {"limits": {"max_elapsed_ms": 150}}), wire.request()
        )
        assert (result.status, result.reason) == ("deadline", "local_deadline")
        assert len(wire.queries) == calls


def test_errors_are_not_empty_evidence(wire: Wire) -> None:
    cases = {
        "explicit-empty": "empty",
        "bare-empty": "empty",
        "malformed-mixed": "invalid",
        "invalid-json": "invalid",
        "missing-records": "invalid",
        "no-blocks": "invalid",
        "nontext-mixed": "invalid",
        "errors-with-rows": "unavailable",
        "tool-error": "unavailable",
        "forbidden": "denied",
        "notice": "truncated",
        "echoed-bearer": "invalid",
        "mcp-metadata-error": "unavailable",
        "mcp-metadata-truncated": "truncated",
        "noncanonical-number": "invalid",
        "partial-state": "truncated",
        "extra-error": "unavailable",
    }
    for variant, status in cases.items():
        wire.result = WIRE["responses"][variant]
        result = _read(wire.config(), wire.request())
        assert (variant, result.status) == (variant, status)
        assert TOKEN not in result.model_dump_json()
        if variant == "notice":
            assert (
                result.evidence
                and result.evidence.metadata[0]["grail"]["notifications"][0]["notificationType"]
                == "RESULT_TRUNCATED"
            )
    for wire.http_status, status in ((401, "denied"), (403, "denied"), (500, "unavailable")):
        result = _read(wire.config(), wire.request())
        assert result.status == status and TOKEN not in result.model_dump_json()
    assert len(wire.queries) == len(cases) + 3


def test_deadline_does_not_wait_for_preparation(
    wire: Wire, monkeypatch: pytest.MonkeyPatch
) -> None:
    from kimera.container.integrations.dynatrace import evidence_provider as provider

    release = threading.Event()
    entered = threading.Event()
    original = provider._prepare

    def delayed(*args: Any, **kwargs: Any) -> Any:
        entered.set()
        if not release.wait(2):
            raise AssertionError("caller did not return during preparation")
        return original(*args, **kwargs)

    monkeypatch.setattr(provider, "_prepare", delayed)
    deployment = provider.EvidenceDeployment.model_validate(wire.config())

    async def read() -> None:
        try:
            result = await provider.read_evidence(
                deployment, wire.request(limits={"max_elapsed_ms": 120})
            )
            assert entered.is_set() and result.status == "deadline" and not wire.methods
        finally:
            release.set()

    asyncio.run(read())
    assert not wire.methods
