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

"""The dual-run report model."""

import json
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict

from dualrun.diff import FieldDiff
from dualrun.observation import Observation


class Status(StrEnum):
    """The per-fixture comparison outcome.

    ``unmigrated`` is itself the difference report while a slice has no Go
    implementation: the fixture cannot diverge because nothing runs on the Go
    side yet, and the attached legacy capture is the migration reference.
    """

    MATCH = "match"
    DIVERGENT = "divergent"
    UNMIGRATED = "unmigrated"
    ERROR = "error"


class ScenarioReport(BaseModel):
    """The comparison outcome of one fixture scenario."""

    model_config = ConfigDict(frozen=True)

    scenario_id: str
    slice: str
    compatibility: str
    baseline_tests: list[str]
    status: Status
    diffs: list[FieldDiff] = []
    legacy_digest: str = ""
    go_digest: str | None = None
    legacy: Observation | None = None
    error: str | None = None


class RunReport(BaseModel):
    """The full dual-run outcome over the fixture set."""

    model_config = ConfigDict(frozen=True)

    scenarios: list[ScenarioReport]

    def counts(self) -> dict[str, int]:
        """Tally scenarios by status."""
        tally: dict[str, int] = {}
        for report in self.scenarios:
            tally[report.status.value] = tally.get(report.status.value, 0) + 1
        return tally

    def to_json(self) -> str:
        """Machine-readable rendering, digests only (captures stay out of the report)."""

        def strip(report: ScenarioReport) -> dict[str, Any]:
            document = report.model_dump(exclude={"legacy"}, mode="json")
            return document

        return json.dumps(
            {
                "counts": self.counts(),
                "scenarios": [strip(report) for report in self.scenarios],
            },
            indent=2,
            sort_keys=True,
        )
