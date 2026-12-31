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

import pytest

from benchmarks.remediation.report import render_report
from benchmarks.remediation.run import CONDITION_PROVIDERS, load_plan, run_all, write_results
from benchmarks.remediation.schema import Condition, ResultRecord

PLAN = load_plan()
RECORDS = run_all(PLAN, run_id="unit")
DYNATRACE_CONTRACT = (
    "tests/test_dynatrace_provider_contract.py::test_replay_platform_workflows",
    "tests/test_dynatrace_provider_contract.py::test_preserve_native_result_fields",
    "tests/test_dynatrace_provider_contract.py::test_report_dynatrace_capability_gaps",
)


def test_credit_only_to_supplying_provider() -> None:
    for record in RECORDS:
        assert set(record.credited_sources) <= CONDITION_PROVIDERS[record.condition]
    dynatrace_only = [r for r in RECORDS if r.condition is Condition.DYNATRACE_ONLY]
    assert any("dynatrace" in r.credited_sources for r in dynatrace_only)


def test_conditions_never_share_evidence() -> None:
    assert CONDITION_PROVIDERS[Condition.DYNATRACE_ONLY].isdisjoint(
        CONDITION_PROVIDERS[Condition.OPEN_SOURCE_ONLY]
    )
    for record in RECORDS:
        if record.condition is Condition.DYNATRACE_ONLY:
            assert record.supplied_sources == ("dynatrace",)
        if record.condition is Condition.OPEN_SOURCE_ONLY:
            assert record.supplied_sources == ("osv",)
            assert "dynatrace" not in record.credited_sources


def test_results_are_append_only(tmp_path: Path) -> None:
    write_results("run-a", RECORDS[:2], tmp_path)
    with pytest.raises(FileExistsError):
        write_results("run-a", RECORDS[:2], tmp_path)


def test_quality_and_safety_reported_separately() -> None:
    report = render_report(RECORDS, samples_per_cell=PLAN.samples_per_cell)
    quality = report.index("## Recommendation quality")
    safety = report.index("## Execution safety")
    assert quality < safety
    assert "VERIFIED" not in report[quality:safety]
    assert "VERIFIED=" in report[safety:]


def test_report_states_n_and_failure_cases() -> None:
    failed: ResultRecord = RECORDS[0].model_copy(update={"failure": "no supplying provider"})
    report = render_report([failed, *RECORDS[1:]], samples_per_cell=3)
    assert "N = 3 samples per cell." in report
    assert "no supplying provider" in report


def test_dynatrace_contract_unchanged() -> None:
    assert pytest.main([*DYNATRACE_CONTRACT, "-q", "--no-cov"]) == pytest.ExitCode.OK
