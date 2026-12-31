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
from pathlib import Path
from typing import Any, Literal, Protocol

import yaml
from pydantic import BaseModel, ConfigDict, Field

Status = Literal["ok", "tool_error", "rpc_error"]


class Scenario(BaseModel):
    """One read-surface call and the status it must produce."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    tool: Literal["list-records", "get-record"]
    arguments: dict[str, Any] = Field(default_factory=dict)
    expected_status: Status
    deterministic: bool = True
    source: Literal["fixture", "adversarial"] = "fixture"


class ScenarioFile(BaseModel):
    """The methodology run count and the scenarios it applies to."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    n_runs: int = Field(ge=2)
    scenarios: list[Scenario]


class Transport(Protocol):
    """Send one tool call to the system under test."""

    def call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Return the decoded JSON-RPC reply."""
        ...


def load_scenarios(path: Path) -> ScenarioFile:
    """Validate the scenario file and reject adversarial sources until fixtures exist."""
    loaded = ScenarioFile.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    if any(scenario.source == "adversarial" for scenario in loaded.scenarios):
        raise ValueError("Adversarial scenarios need fixtures that do not exist yet")
    return loaded
