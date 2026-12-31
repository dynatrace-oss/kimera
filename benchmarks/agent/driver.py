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

import json
from pathlib import Path
from typing import Any, Protocol

import anthropic
import mcp_types as mcp
from anthropic.types import TextBlock, ToolParam, ToolUseBlock

from benchmarks.agent.trial import Task, ToolCall, TrialLog
from kimera.evidence_mcp.protocol import DEFAULT_CAP, REVISION, TOOLS, Reader

DEFAULT_MAX_TURNS = 12
MAX_OUTPUT_TOKENS = 2048
_META: dict[str, object] = {
    mcp.PROTOCOL_VERSION_META_KEY: REVISION,
    mcp.CLIENT_CAPABILITIES_META_KEY: {},
}


class AgentDriver(Protocol):
    """Run one task once and return its trial log."""

    def run_trial(self, task: Task, trial_id: str) -> TrialLog:
        """Run the task and return a log, including failed runs."""
        ...


def _anthropic_tools() -> list[ToolParam]:
    tools: list[ToolParam] = []
    for tool in TOOLS:
        spec = tool.model_dump(by_alias=True, exclude_none=True)
        tools.append(
            ToolParam(
                name=spec["name"],
                description=spec.get("description", ""),
                input_schema=spec["inputSchema"],
            )
        )
    return tools


class AnthropicDriver:
    """Run tasks through the Anthropic messages API against the evidence read surface."""

    def __init__(self, *, model: str, snapshot: Path, max_turns: int) -> None:
        """Bind the model, the saved assessment and the turn budget."""
        self._model = model
        self._max_turns = max_turns
        self._reader = Reader.open(snapshot, DEFAULT_CAP)
        self._tools = _anthropic_tools()
        self._client = anthropic.Anthropic()

    def run_trial(self, task: Task, trial_id: str) -> TrialLog:
        """Loop over tool calls until the model answers or the turn budget ends."""
        # The SDK parameter unions do not accept response blocks as typed values.
        messages: list[Any] = [{"role": "user", "content": task.prompt}]
        calls: list[ToolCall] = []
        failures: list[str] = []
        input_tokens = output_tokens = 0
        final_text = ""
        for _ in range(self._max_turns):
            try:
                response = self._client.messages.create(
                    model=self._model,
                    max_tokens=MAX_OUTPUT_TOKENS,
                    tools=self._tools,
                    messages=messages,
                )
            except anthropic.APIError as exc:
                failures.append(f"api error: {exc}")
                break
            input_tokens += response.usage.input_tokens
            output_tokens += response.usage.output_tokens
            messages.append({"role": "assistant", "content": response.content})
            if response.stop_reason != "tool_use":
                final_text = "".join(b.text for b in response.content if isinstance(b, TextBlock))
                break
            results = [
                self._call_tool(block, calls, failures)
                for block in response.content
                if isinstance(block, ToolUseBlock)
            ]
            messages.append({"role": "user", "content": results})
        else:
            failures.append("turn budget exhausted")
        return TrialLog(
            trial_id=trial_id,
            task_id=task.id,
            model=self._model,
            success=not failures and task.succeeded(final_text),
            tool_calls=calls,
            interventions=0,
            failures=failures,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
        )

    def _call_tool(
        self, block: ToolUseBlock, calls: list[ToolCall], failures: list[str]
    ) -> dict[str, Any]:
        frame = {
            "jsonrpc": "2.0",
            "id": block.id,
            "method": "tools/call",
            "params": {"_meta": _META, "name": block.name, "arguments": block.input},
        }
        reply = self._reader.reply(json.dumps(frame).encode()).decode().strip()
        is_error = "error" in json.loads(reply)
        if is_error:
            failures.append(f"tool {block.name}: error reply")
        calls.append(ToolCall(name=block.name, arguments=block.input, reply=reply))
        return {
            "type": "tool_result",
            "tool_use_id": block.id,
            "content": reply,
            "is_error": is_error,
        }
