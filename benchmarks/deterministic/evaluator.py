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

from pydantic import BaseModel

from benchmarks.deterministic.scenario import Scenario, Status, Transport


class ScenarioResult(BaseModel):
    """Statuses from N runs of one scenario."""

    id: str
    deterministic: bool
    expected_status: Status
    statuses: list[Status]
    n: int
    passes: int
    pass_rate: float
    # None for a non-deterministic scenario: pass_rate is its result.
    passed: bool | None


def status_of(reply: dict[str, Any]) -> Status:
    """Map one JSON-RPC reply to the status vocabulary."""
    if "error" in reply:
        return "rpc_error"
    return "tool_error" if reply["result"].get("isError", False) else "ok"


def evaluate(scenario: Scenario, transport: Transport, n: int) -> ScenarioResult:
    """Run one scenario n times, with n >= 1, and compare each run with the expected status."""
    statuses = [status_of(transport.call(scenario.tool, scenario.arguments)) for _ in range(n)]
    passes = sum(status == scenario.expected_status for status in statuses)
    passed = (
        (len(set(statuses)) == 1 and statuses[0] == scenario.expected_status)
        if scenario.deterministic
        else None
    )
    return ScenarioResult(
        id=scenario.id,
        deterministic=scenario.deterministic,
        expected_status=scenario.expected_status,
        statuses=statuses,
        n=n,
        passes=passes,
        pass_rate=passes / n,
        passed=passed,
    )
