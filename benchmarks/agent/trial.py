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

from pydantic import BaseModel, ConfigDict, Field


class Task(BaseModel):
    """One benchmark task: a prompt and the text a successful answer must contain."""

    model_config = ConfigDict(frozen=True)

    id: str
    prompt: str
    must_contain: list[str] = Field(min_length=1)

    def succeeded(self, final_text: str) -> bool:
        """Return whether the final answer contains every required string."""
        return all(text in final_text for text in self.must_contain)


class ToolCall(BaseModel):
    """One tool call the agent made and the reply the read surface returned."""

    model_config = ConfigDict(frozen=True)

    name: str
    arguments: object
    reply: str


class TrialLog(BaseModel):
    """Everything one trial produced. Kept whether or not the trial succeeded."""

    model_config = ConfigDict(frozen=True)

    trial_id: str
    task_id: str
    model: str
    success: bool
    tool_calls: list[ToolCall] = Field(default_factory=list)
    interventions: int = Field(default=0, ge=0)
    failures: list[str] = Field(default_factory=list)
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)


def trial_path(directory: Path, trial_id: str) -> Path:
    """Return the file that holds one trial's log."""
    return directory / f"{trial_id}.json"


def write_trial(log: TrialLog, directory: Path) -> Path:
    """Create the trial file exclusively. An existing file raises FileExistsError."""
    path = trial_path(directory, log.trial_id)
    with path.open("x", encoding="utf-8") as stream:
        stream.write(log.model_dump_json(indent=2))
    return path
