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
from time import monotonic
from typing import Any

import httpx2
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client
from mcp.shared.exceptions import MCPError
from mcp.types import CallToolRequest, CallToolRequestParams, CallToolResult

from .evidence_query import EvidenceDeployment, _Query
from .mcp_client import DynatraceMCPClient, _denial_status

_TOOL = "execute-dql"
_ARG = "dqlQueryString"


class _NativeResult(CallToolResult, extra="allow"):
    """Keep gateway extensions such as top-level errors that the default SDK model drops."""


def _metadata_signal(value: object) -> str | None:
    if not isinstance(value, dict):
        return "invalid_response"
    error = value.get("error") or value.get("errors")
    if error:
        for detail in error if isinstance(error, list) else [error]:
            if isinstance(detail, dict):
                code = str(detail.get("code", detail.get("status", "")))
                if code in ("401", "403"):
                    return f"http_{code}"
                if code in ("ACCESS_DENIED", "PERMISSION_DENIED", "FORBIDDEN", "UNAUTHORIZED"):
                    return "permission_denied"
        return "gateway_error"
    state = value.get("state", value.get("status", "SUCCEEDED"))
    partial = state in ("PARTIAL", "TRUNCATED", "INCOMPLETE")
    if not partial and state not in ("SUCCEEDED", "SUCCESSFUL", "SUCCESS", "COMPLETED"):
        return "gateway_cancelled" if state in ("CANCELLED", "CANCELED") else "gateway_error"
    partial |= any(
        value.get(key) for key in ("truncated", "isTruncated", "partial", "isPartial", "hasMore")
    )
    for key in ("metadata", "grail", "_meta"):
        if key in value and (signal := _metadata_signal(value[key])):
            if signal != "backend_partial":
                return signal
            partial = True
    notices = value.get("notifications", [])
    if not isinstance(notices, list):
        return "invalid_response"
    for notice in notices:
        if not isinstance(notice, dict):
            return "invalid_response"
        severity = str(notice.get("severity", "")).upper()
        kind = str(notice.get("notificationType", "")).upper()
        if "PERMISSION" in kind or kind in ("ACCESS_DENIED", "FORBIDDEN", "UNAUTHORIZED"):
            return "permission_denied"
        if severity == "ERROR":
            return "gateway_error"
        if severity not in ("INFO", "INFORMATION") or any(
            tag in kind for tag in ("LIMIT", "TRUNCAT", "PARTIAL", "SAMPL")
        ):
            partial = True
    return "backend_partial" if partial else None


def _approved(schema: dict[str, Any], digest: str) -> bool:
    canonical = json.dumps(
        schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )
    if hashlib.sha256(canonical.encode()).hexdigest() != digest:
        return False
    properties = schema.get("properties")
    argument = properties.get(_ARG) if isinstance(properties, dict) else None
    return (
        schema.get("type") == "object"
        and schema.get("required") == [_ARG]
        and not schema.keys()
        - {
            "type",
            "properties",
            "required",
            "additionalProperties",
            "title",
            "description",
            "$schema",
        }
        and isinstance(argument, dict)
        and argument.get("type") == "string"
        and not argument.keys() - {"type", "title", "description"}
    )


async def _check_status(response: httpx2.Response) -> None:
    # The SDK otherwise collapses HTTP 401/403 into a generic JSON-RPC error.
    if response.status_code in (401, 403):
        response.raise_for_status()


async def _retrieve(
    deployment: EvidenceDeployment, query: _Query, deadline: float
) -> CallToolResult | str:
    url = DynatraceMCPClient._build_gateway_url(deployment.origin)
    headers = {"Authorization": f"Bearer {deployment.bearer.get_secret_value()}"}

    async def check_deadline(_: httpx2.Request) -> None:
        if monotonic() >= deadline:
            raise TimeoutError

    try:
        async with create_mcp_http_client(headers=headers) as client:
            client.max_redirects = 0
            client.event_hooks["request"].append(check_deadline)
            client.event_hooks["response"].append(_check_status)
            async with streamable_http_client(url, http_client=client) as (read, write):
                async with ClientSession(read, write) as session:
                    implementation = (await session.initialize()).server_info
                    if (implementation.name, implementation.version) != (
                        deployment.server_name,
                        deployment.server_build,
                    ):
                        return "server_pin_mismatch"
                    listing = await session.list_tools()
                    tools = [tool for tool in listing.tools if tool.name == _TOOL]
                    if (
                        listing.next_cursor is not None
                        or len(tools) != 1
                        or not _approved(tools[0].input_schema, deployment.schema_sha256)
                    ):
                        return "tool_contract_mismatch"
                    if monotonic() >= deadline:
                        return "local_deadline"
                    params = CallToolRequestParams(name=_TOOL, arguments={_ARG: query.text})
                    try:
                        result = await session.send_request(
                            CallToolRequest(params=params), _NativeResult
                        )
                    except MCPError as exc:
                        if exc.error.code in (401, 403):
                            return f"http_{exc.error.code}"
                        return "gateway_unavailable"
                    if not result.is_error:
                        await session.validate_tool_result(_TOOL, result)
                    return result
    except Exception as exc:
        return (
            f"http_{code}" if (code := _denial_status(exc)) is not None else "gateway_unavailable"
        )
