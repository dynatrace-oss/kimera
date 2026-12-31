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
from collections.abc import Mapping, Sequence
from enum import StrEnum
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict

from dualrun.contracts import check_crd_contract, check_dynatrace_contract, snapshot_path
from dualrun.drivers import LegacyDriver
from dualrun.harness import run_report
from dualrun.report import Status
from dualrun.scenarios import Scenario
from dualrun.slices import Slice


class EvidenceKind(StrEnum):
    """The five evidence kinds a slice must present to pass."""

    GOLDEN_MATCH = "golden-match"
    DYNATRACE_CONTRACT = "dynatrace-contract"
    CR_CONTRACT = "cr-contract"
    FAILURE_INJECTION = "failure-injection"
    RESOURCE_BENCHMARK = "resource-benchmark"


Verdict = Literal["pass", "blocked"]


class SliceVerdict(BaseModel):
    """The verdict and its reason for one slice."""

    model_config = ConfigDict(frozen=True)

    slice: str
    verdict: Verdict
    reason: str


Evidence = Mapping[EvidenceKind, bool]


def judge_slice(slice_: Slice, evidence: Evidence) -> SliceVerdict:
    """Pass a slice only when it has a Go driver and every evidence kind holds."""
    if slice_.go_driver is None:
        return SliceVerdict(slice=slice_.id, verdict="blocked", reason="no Go implementation")
    missing = [kind.value for kind in EvidenceKind if not evidence.get(kind, False)]
    if missing:
        return SliceVerdict(
            slice=slice_.id,
            verdict="blocked",
            reason=f"missing evidence: {', '.join(missing)}",
        )
    return SliceVerdict(slice=slice_.id, verdict="pass", reason="all evidence present")


def gate_report(slices: Sequence[Slice], evidence: Mapping[str, Evidence]) -> list[SliceVerdict]:
    """Judge every slice in registry order; a slice without evidence is judged on no evidence."""
    return [judge_slice(slice_, evidence.get(slice_.id, {})) for slice_ in slices]


def exit_code(verdicts: Sequence[SliceVerdict]) -> int:
    """Return 1 when any slice did not pass, else 0."""
    return 0 if all(verdict.verdict == "pass" for verdict in verdicts) else 1


def gate_json(verdicts: Sequence[SliceVerdict]) -> str:
    """Render the verdicts as the gate's JSON output."""
    document = {"verdicts": [verdict.model_dump(mode="json") for verdict in verdicts]}
    return json.dumps(document, indent=2, sort_keys=True)


def collect_evidence(
    scenarios: Sequence[Scenario],
    slices: Sequence[Slice],
    contracts_dir: Path,
    controller_dir: Path,
) -> dict[str, Evidence]:
    """Gather per-slice evidence from the dual run and the two contract checks."""
    report = run_report(list(scenarios), list(slices), LegacyDriver(), {})
    dynatrace_clean = not check_dynatrace_contract(
        snapshot_path(contracts_dir, "dynatrace-provider")
    )
    cr_clean = not check_crd_contract(snapshot_path(contracts_dir, "crd-api"), controller_dir)
    evidence: dict[str, Evidence] = {}
    for slice_ in slices:
        results = [result for result in report.scenarios if result.slice == slice_.id]
        evidence[slice_.id] = {
            EvidenceKind.GOLDEN_MATCH: bool(results)
            and all(result.status is Status.MATCH for result in results),
            EvidenceKind.DYNATRACE_CONTRACT: dynatrace_clean,
            EvidenceKind.CR_CONTRACT: cr_clean,
            # No failure-injection or benchmark source exists in the repo yet.
            EvidenceKind.FAILURE_INJECTION: False,
            EvidenceKind.RESOURCE_BENCHMARK: False,
        }
    return evidence
