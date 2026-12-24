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

"""Declarative fixture scenarios.

One scenario reproduces one TICKET baseline fixture as a runnable CLI (or
transport) invocation against the same mocked cluster environment. The
registry is data, not code, so the harness proves fixture coverage by
comparing ``baseline_tests`` against pytest's own collection of
tests/baseline.
"""

from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field


class DriverKind(StrEnum):
    """Which execution driver runs the scenario."""

    CLI = "cli"
    EXEC = "exec"


class Compatibility(StrEnum):
    """The fixture's compatibility disposition.

    Contract behaviors must be preserved where safe; removal behaviors are the
    unsafe legacy effects the migration is expected to remove, mirroring the
    two test classes of the TICKET baseline.
    """

    CONTRACT = "contract"
    REMOVAL = "removal"


class Environment(BaseModel):
    """The mocked-cluster variant a scenario runs against.

    Defaults reproduce the baseline conftest: one deployment ``ledger`` in
    namespace ``payments`` with one running pod ``ledger-0``, no services, no
    network policies, and the LLM completion mocked to return one ingress
    NetworkPolicy document.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    pod_limits: bool = False
    network_policy_names: list[str] = []
    deny_deployments: bool = False
    applied_journal: bool = False
    enrichment: bool = False
    input_files: dict[str, str] = {}
    patch_subprocess: bool = False


class Scenario(BaseModel):
    """One dual-run fixture scenario bound to its TICKET baseline tests."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    slice: str
    compatibility: Compatibility
    driver: DriverKind = DriverKind.CLI
    invocations: list[list[str]] = Field(min_length=1)
    baseline_tests: list[str] = Field(min_length=1)
    environment: Environment = Field(default_factory=Environment)

    def model_post_init(self, context: Any, /) -> None:
        """Reject blank identifiers and arguments early."""
        if not self.id.strip() or not self.slice.strip():
            raise ValueError("scenario id and slice must be nonblank")
        for invocation in self.invocations:
            if not invocation:
                raise ValueError("an invocation must name at least the command")


def load_scenarios(path: Path) -> list[Scenario]:
    """Load and validate the scenario registry."""
    document = yaml.safe_load(path.read_text())
    if not isinstance(document, dict) or document.get("version") != 1:
        raise ValueError(f"{path}: expected a version-1 scenario registry")
    scenarios = [Scenario.model_validate(entry) for entry in document["scenarios"]]
    ids = [scenario.id for scenario in scenarios]
    if len(ids) != len(set(ids)):
        raise ValueError(f"{path}: duplicate scenario ids")
    return scenarios
