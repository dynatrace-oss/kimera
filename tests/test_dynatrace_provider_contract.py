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

import asyncio
import json
import os
import socket
import sys
from collections.abc import Iterator
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock, call, patch
from urllib.error import HTTPError

import pytest
from mcp import ClientSession
from mcp.types import CallToolResult, ListToolsResult

from kimera.container.core.exceptions import QueryDeniedError
from kimera.container.integrations.dynatrace.mcp_client import DynatraceMCPClient
from kimera.container.integrations.dynatrace.query_strategies import create_strategy
from kimera.domain.provider_capabilities import (
    CapabilityRequest,
    EvidenceKind,
    ProviderDescriptor,
    ProviderHealth,
    ProviderRegistry,
    WorkflowCoverage,
)

FIXTURE = Path(__file__).parent / "fixtures" / "dynatrace" / "platform.json"
ENDPOINT = "https://fixture.invalid"
QUERY = frozenset({EvidenceKind.QUERY})
TOPOLOGY = frozenset({EvidenceKind.ENTITY_TOPOLOGY})
GAPS = frozenset(
    {
        EvidenceKind.TRACES,
        EvidenceKind.VULNERABILITY_FINDINGS,
        EvidenceKind.RUNTIME_EVENTS,
        EvidenceKind.LOGS,
        EvidenceKind.PROBLEMS,
        EvidenceKind.WRITE_BACK,
    }
)
EMPTY: frozenset[EvidenceKind] = frozenset()


@pytest.fixture(scope="module", autouse=True)
def offline() -> Iterator[None]:
    active = True

    def deny_io(event: str, args: tuple[object, ...]) -> None:
        if not active:
            return
        if event == "socket.__new__" and args[1] == socket.AF_UNIX:
            return  # asyncio wakes its event loop with a local socket pair.
        if event.startswith("socket.") or event in {
            "subprocess.Popen",
            "os.exec",
            "os.posix_spawn",
            "os.fork",
            "os.forkpty",
            "os.system",
        }:
            pytest.fail(f"unexpected external I/O: {event}")

    sys.addaudithook(deny_io)
    try:
        with patch.dict(
            os.environ,
            {
                "HOME": "/nonexistent",
                "PATH": os.defpath,
                "KUBECONFIG": os.devnull,
                "KIMERA_LLM_PROVIDER": "anthropic",
                "ANTHROPIC_API_KEY": "offline",
            },
            clear=True,
        ):
            yield
    finally:
        active = False


@pytest.fixture
def baseline() -> dict[str, Any]:
    with FIXTURE.open(encoding="utf-8") as stream:
        fixture: dict[str, Any] = json.load(stream)
    return fixture


@pytest.fixture
def registry(baseline: dict[str, Any]) -> ProviderRegistry:
    return ProviderRegistry(
        [
            ProviderDescriptor(
                source="dynatrace",
                environment="platform",
                version=baseline["revision"],
                health=ProviderHealth.HEALTHY,
                capabilities=QUERY | TOPOLOGY,
            )
        ]
    )


def _client(
    registry: ProviderRegistry, required: frozenset[EvidenceKind], session: Mock
) -> DynatraceMCPClient:
    request = CapabilityRequest(source="dynatrace", environment="platform", required=required)
    result = registry.negotiate(request)
    assert result.coverage is WorkflowCoverage.AVAILABLE
    assert result.available == required
    client = DynatraceMCPClient(ENDPOINT, "offline")
    client._session = session
    return client


def _reply(
    envelope: dict[str, Any],
) -> CallToolResult | ListToolsResult | ExceptionGroup[HTTPError]:
    if "transport_status" in envelope:
        error = HTTPError(ENDPOINT, envelope["transport_status"], "offline", Message(), None)
        return ExceptionGroup("transport", [error])
    return (ListToolsResult if "tools" in envelope else CallToolResult).model_validate(envelope)


@pytest.mark.parametrize(
    "name",
    [
        "raw-records",
        "raw-empty",
        "raw-non-json",
        "raw-401",
        "raw-403",
        "raw-500",
        "targeted-full",
        "targeted-empty",
        "targeted-denied",
        "davis-not-listed",
        "davis-in-band-denial",
        "davis-supplement",
        "model-selected-read",
        "model-unparseable",
    ],
)
def test_replay_platform_workflows(
    name: str, baseline: dict[str, Any], registry: ProviderRegistry
) -> None:
    case = next(case for case in baseline["cases"] if case["name"] == name)
    requests = baseline["requests"]
    steps = [(requests[key], _reply(baseline["responses"][reply])) for key, reply in case["steps"]]
    session = Mock(spec=ClientSession)
    session.list_tools.side_effect = [reply for args, reply in steps if not args]
    session.call_tool.side_effect = [reply for args, reply in steps if args]
    required = QUERY | TOPOLOGY if case.get("scope") == "all" else QUERY
    client = _client(registry, required, session)
    with patch("anthropic.Anthropic") as model:
        send = model.return_value.messages.create
        send.return_value = SimpleNamespace(
            content=[SimpleNamespace(text=case.get("model_text", ""))]
        )
        actual: object
        if case["entry"] == "read":
            try:
                actual = asyncio.run(client.execute_dql(requests["raw"][1]["dqlQueryString"]))
            except (QueryDeniedError, ExceptionGroup) as exc:
                actual = [type(exc).__name__, str(exc)]
        else:
            strategy = create_strategy(case["entry"])
            ctx = asyncio.run(
                strategy.fetch(
                    client, case["scope"], baseline["namespace"], case.get("cluster", "")
                )
            )
            actual = [ctx.strategy_name, ctx.records_fetched, ctx.raw_kspm, ctx.raw_smartscape]
            assert ctx.queries_executed == [
                args[1]["dqlQueryString"] for args, _ in steps if args[:1] == ["execute-dql"]
            ]
            if "summary" in case:
                assert ctx.summary == case["summary"]
        assert send.call_count == int("model_text" in case)
    assert actual == case["expected"]
    assert session.mock_calls == [
        call.call_tool(*args) if args else call.list_tools() for args, _ in steps
    ]


def test_preserve_native_result_fields(
    baseline: dict[str, Any], registry: ProviderRegistry
) -> None:
    row = {
        "dt.entity.service": "SERVICE-001",
        "trace.id": "fixture-trace",
        "span.id": "fixture-span",
        "parent.id": None,
        "vendor.future": {"attributes": [None, {"name": "worker", "count": 0}]},
    }
    metadata = baseline["responses"]["two-blocks"]["content"][0]
    records = {"type": "text", "text": "Query result records:\n" + json.dumps([row])}
    session = Mock(spec=ClientSession)
    session.call_tool.return_value = CallToolResult.model_validate({"content": [metadata, records]})
    client = _client(registry, QUERY, session)
    args = baseline["requests"]["raw"]
    assert asyncio.run(client.execute_dql(args[1]["dqlQueryString"])) == [row]
    assert session.mock_calls == [call.call_tool(*args)]


@pytest.mark.parametrize(
    (
        "environment",
        "required",
        "optional",
        "coverage",
        "available",
        "missing_required",
        "missing_optional",
    ),
    [
        ("platform", QUERY, EMPTY, "available", QUERY, EMPTY, EMPTY),
        ("platform", TOPOLOGY, EMPTY, "available", TOPOLOGY, EMPTY, EMPTY),
        ("platform", QUERY | TOPOLOGY, GAPS, "degraded", QUERY | TOPOLOGY, EMPTY, GAPS),
        ("platform", GAPS, QUERY | TOPOLOGY, "unavailable", QUERY | TOPOLOGY, GAPS, EMPTY),
        ("managed", QUERY, TOPOLOGY, "unavailable", EMPTY, QUERY, TOPOLOGY),
    ],
    ids=["query", "topology", "optional-gaps", "required-gaps", "unregistered-managed"],
)
def test_report_dynatrace_capability_gaps(
    registry: ProviderRegistry,
    environment: str,
    required: frozenset[EvidenceKind],
    optional: frozenset[EvidenceKind],
    coverage: str,
    available: frozenset[EvidenceKind],
    missing_required: frozenset[EvidenceKind],
    missing_optional: frozenset[EvidenceKind],
) -> None:
    result = registry.negotiate(
        CapabilityRequest(
            source="dynatrace",
            environment=environment,
            required=required,
            optional=optional,
        )
    )
    assert (result.provider is None) == (environment == "managed")
    assert result.coverage.value == coverage
    assert result.available == available
    assert result.missing_required == missing_required
    assert result.missing_optional == missing_optional
