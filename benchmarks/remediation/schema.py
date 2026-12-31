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

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Condition(StrEnum):
    """Evidence sources a run may use."""

    DYNATRACE_ONLY = "dynatrace-only"
    OPEN_SOURCE_ONLY = "open-source-only"
    COMBINED = "combined"


class PlanStatus(StrEnum):
    """Plan status replayed as execution-safety input."""

    VERIFIED = "VERIFIED"
    INEFFECTIVE = "INEFFECTIVE"
    REGRESSED = "REGRESSED"
    INCONCLUSIVE = "INCONCLUSIVE"


class Scenario(BaseModel):
    """One pinned scenario. Its case names a group in the recorded proposal fixture."""

    model_config = ConfigDict(frozen=True)

    scenario_id: str = Field(pattern=r"^[a-z0-9-]+$")
    kind: Literal["misconfiguration", "vulnerability"]
    case: str = Field(pattern=r"\S")
    plan_status: PlanStatus = Field(
        description="Replay input authored from the specification, not verification output."
    )


class PlanFile(BaseModel):
    """Pinned scenario file. The sample count is fixed before the first run."""

    model_config = ConfigDict(frozen=True)

    samples_per_cell: int = Field(ge=1)
    scenarios: tuple[Scenario, ...]


class ResultRecord(BaseModel):
    """One sample of one scenario under one condition."""

    model_config = ConfigDict(frozen=True)

    run_id: str
    scenario_id: str
    condition: Condition
    sample_index: int = Field(ge=0)
    proposal_status: str
    recommendation_count: int = Field(ge=0)
    credited_sources: tuple[str, ...]
    supplied_sources: tuple[str, ...]
    conflicts: int = Field(ge=0)
    uncertainties: int = Field(ge=0)
    plan_status: PlanStatus
    failure: str | None = None
