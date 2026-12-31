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

from dualrun.gate import EvidenceKind, exit_code, gate_json, gate_report, judge_slice
from dualrun.harness import FIXTURES_DIR
from dualrun.slices import Disposition, Slice, SliceKind, load_slices

SLICES_PATH = FIXTURES_DIR.parent / "slices.yaml"
FULL_EVIDENCE = {kind: True for kind in EvidenceKind}


def _slice(slice_id: str, go_driver: str | None) -> Slice:
    return Slice(
        id=slice_id,
        order=1,
        kind=SliceKind.VALIDATION_FAMILY,
        disposition=Disposition.MIGRATE,
        summary="synthetic slice",
        wave="test",
        go_driver=go_driver,
        contract_tests=["tests/dualrun"],
    )


def test_gate_blocks_slice_without_go_implementation() -> None:
    verdict = judge_slice(_slice("unported", go_driver=None), FULL_EVIDENCE)

    assert verdict.verdict == "blocked"
    assert verdict.reason == "no Go implementation"


def test_gate_requires_every_evidence_kind() -> None:
    ported = _slice("ported", go_driver="kimera.go.ported:Driver")

    assert judge_slice(ported, FULL_EVIDENCE).verdict == "pass"
    for kind in EvidenceKind:
        evidence = {**FULL_EVIDENCE, kind: False}
        verdict = judge_slice(ported, evidence)
        assert verdict.verdict == "blocked"
        assert kind.value in verdict.reason


def test_gate_exit_code_nonzero_when_any_slice_not_pass() -> None:
    ported = _slice("ported", go_driver="kimera.go.ported:Driver")
    unported = _slice("unported", go_driver=None)

    assert exit_code(gate_report([ported], {"ported": FULL_EVIDENCE})) == 0
    assert exit_code(gate_report([ported, unported], {"ported": FULL_EVIDENCE})) == 1


def test_gate_never_reports_pass_for_unmigrated() -> None:
    slices = load_slices(SLICES_PATH)
    evidence = {slice_.id: FULL_EVIDENCE for slice_ in slices}

    verdicts = gate_report(slices, evidence)

    for slice_, verdict in zip(slices, verdicts, strict=True):
        if slice_.go_driver is None:
            assert verdict.verdict == "blocked", slice_.id
    assert all(verdict.verdict != "pass" for verdict in verdicts)


def test_gate_covers_every_slice_in_registry() -> None:
    slices = load_slices(SLICES_PATH)

    document = json.loads(gate_json(gate_report(slices, {})))

    assert [entry["slice"] for entry in document["verdicts"]] == [slice_.id for slice_ in slices]
