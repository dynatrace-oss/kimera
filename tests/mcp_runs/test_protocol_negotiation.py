# Copyright 2025 Dynatrace LLC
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

from typing import Any

import anyio
import pytest
from mcp import Client
from mcp.server.mcpserver import MCPServer
from mcp.types import CallToolResult, Tool

from kimera.mcp import composition, server
from kimera.mcp.runs.tools import RunTools
from tests.mcp_runs.test_run_tools import FakeRunClient

RUN_TOOL_NAMES = {"plan_run", "create_run", "get_run", "watch_run", "suspend_run", "cancel_run"}
IDENTITY_ARGUMENT_NAMES = {"subject", "sub", "user", "user_id", "principal", "identity", "owner"}


def _run_tools() -> RunTools:
    return RunTools(FakeRunClient(), server_subject="svc-kimera", claims_provider=lambda: None)


def _server_with_run_tools() -> MCPServer[Any]:
    target: MCPServer[Any] = MCPServer(name="kimera-test")
    server.register_run_tools(target, _run_tools())
    return target


async def _list_tools(target: MCPServer[Any]) -> list[Tool]:
    async with Client(target) as client:
        return (await client.list_tools()).tools


async def _call(target: MCPServer[Any], name: str, arguments: dict[str, Any]) -> CallToolResult:
    async with Client(target) as client:
        return await client.call_tool(name, arguments)


def test_run_tools_absent_from_server_without_run_client() -> None:
    names = {tool.name for tool in anyio.run(_list_tools, server.mcp_server)}
    assert "list_techniques" in names
    assert names.isdisjoint(RUN_TOOL_NAMES)


def test_run_tools_listed_once_client_configured() -> None:
    names = {tool.name for tool in anyio.run(_list_tools, _server_with_run_tools())}
    assert names == RUN_TOOL_NAMES


def test_composition_builds_run_tools_only_from_a_client(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(composition, "run_client_for_server", lambda: None)
    assert composition.run_tools_for_server() is None
    monkeypatch.setattr(composition, "run_client_for_server", lambda: FakeRunClient())
    assert isinstance(composition.run_tools_for_server(), RunTools)


def test_run_tool_schemas_declare_no_identity_property() -> None:
    for tool in anyio.run(_list_tools, _server_with_run_tools()):
        properties = set(tool.input_schema.get("properties", {}))
        assert properties.isdisjoint(IDENTITY_ARGUMENT_NAMES), tool.name


def test_identity_argument_rejected_over_protocol() -> None:
    arguments = {"arguments": {"run_id": "run-0001", "subject": "mallory"}}
    result = anyio.run(_call, _server_with_run_tools(), "get_run", arguments)
    assert result.is_error is True
    assert not result.structured_content
    assert any("Error executing tool get_run" in getattr(b, "text", "") for b in result.content)
