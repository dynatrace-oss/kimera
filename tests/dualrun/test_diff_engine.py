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

"""Synthetic-pair proof that the dual-run diff engine is non-vacuous.

Every case builds the pair by hand so the test oracle does not depend on the
implementation under test. The cases are the ones the migration adjudication
names: match, field-divergent, missing-key, type-divergent and ordering.
"""

from dualrun.diff import DiffKind, diff_observations, diff_structures
from dualrun.normalize import normalize
from dualrun.observation import ApiCallRecord, InvocationObservation, Observation


def _observation(**overrides: object) -> Observation:
    base: dict[str, object] = {
        "invocations": [
            InvocationObservation(
                args=["assess", "--json"], exit_code=0, stdout="out", stderr="err"
            )
        ],
        "files": {"kimera-remediations.yaml": "kind: NetworkPolicy\n"},
        "journal": {"version": 3, "operations": [{"state": "applied"}]},
        "api_calls": [ApiCallRecord(api="networking", method="create", args=[], kwargs={})],
        "error": None,
    }
    base.update(overrides)
    return Observation.model_validate(base)


class TestStructuralDiff:
    def test_identical_structures_report_no_differences(self) -> None:
        structure = {"a": 1, "b": [1, 2, {"c": None}], "d": {"e": "x"}}
        assert diff_structures(structure, structure) == []

    def test_scalar_value_difference_reports_path_and_values(self) -> None:
        [diff] = diff_structures({"a": 1}, {"a": 2})
        assert diff.kind is DiffKind.VALUE
        assert diff.path == "a"
        assert diff.legacy == 1
        assert diff.go == 2

    def test_nested_field_difference_reports_dotted_path(self) -> None:
        legacy = {"journal": {"operations": [{"state": "applied"}]}}
        go = {"journal": {"operations": [{"state": "cleanup_verified"}]}}
        [diff] = diff_structures(legacy, go)
        assert diff.kind is DiffKind.VALUE
        assert diff.path == "journal.operations[0].state"
        assert diff.legacy == "applied"
        assert diff.go == "cleanup_verified"

    def test_missing_key_in_go_reports_missing_in_go(self) -> None:
        [diff] = diff_structures({"a": 1, "b": 2}, {"a": 1})
        assert diff.kind is DiffKind.MISSING_IN_GO
        assert diff.path == "b"
        assert diff.legacy == 2

    def test_missing_key_in_legacy_reports_missing_in_legacy(self) -> None:
        [diff] = diff_structures({"a": 1}, {"a": 1, "b": 2})
        assert diff.kind is DiffKind.MISSING_IN_LEGACY
        assert diff.path == "b"
        assert diff.go == 2

    def test_type_divergence_reports_type_diff(self) -> None:
        [diff] = diff_structures({"a": "1"}, {"a": 1})
        assert diff.kind is DiffKind.TYPE
        assert diff.path == "a"
        assert diff.legacy == "1"
        assert diff.go == 1

    def test_bool_is_type_divergent_from_int(self) -> None:
        # Python's bool subclasses int, so a naive equality check would miss this.
        [diff] = diff_structures({"flag": True}, {"flag": 1})
        assert diff.kind is DiffKind.TYPE

    def test_list_reordering_reports_ordering_once(self) -> None:
        legacy = {"calls": [{"m": 1}, {"m": 2}]}
        go = {"calls": [{"m": 2}, {"m": 1}]}
        diffs = diff_structures(legacy, go)
        assert len(diffs) == 1
        assert diffs[0].kind is DiffKind.ORDERING
        assert diffs[0].path == "calls"

    def test_list_length_difference_reports_missing_indices(self) -> None:
        diffs = diff_structures({"items": [1, 2, 3]}, {"items": [1]})
        assert {d.kind for d in diffs} == {DiffKind.MISSING_IN_GO}
        assert {d.path for d in diffs} == {"items[1]", "items[2]"}

    def test_none_is_a_value_not_absence(self) -> None:
        assert diff_structures({"a": None}, {"a": None}) == []
        [diff] = diff_structures({"a": None}, {"a": 1})
        assert diff.kind is DiffKind.VALUE

    def test_empty_containers_are_not_missing_keys(self) -> None:
        assert diff_structures({"a": []}, {"a": []}) == []
        [diff] = diff_structures({"a": {}}, {"a": []})
        assert diff.kind is DiffKind.TYPE


class TestObservationDiff:
    def test_identical_observations_match(self) -> None:
        assert diff_observations(_observation(), _observation()) == []

    def test_stdout_difference_is_one_field(self) -> None:
        legacy = _observation()
        go = _observation(
            invocations=[
                InvocationObservation(
                    args=["assess", "--json"], exit_code=0, stdout="changed", stderr="err"
                )
            ]
        )
        diffs = diff_observations(legacy, go)
        assert {d.path for d in diffs} == {"invocations[0].stdout"}

    def test_api_call_difference_reports_call_index(self) -> None:
        legacy = _observation()
        go = _observation(
            api_calls=[ApiCallRecord(api="networking", method="delete", args=[], kwargs={})]
        )
        diffs = diff_observations(legacy, go)
        assert {d.path for d in diffs} == {"api_calls[0].method"}

    def test_digest_is_stable_and_sensitive(self) -> None:
        assert _observation().digest() == _observation().digest()
        assert _observation().digest() != _observation(files={}).digest()


class TestNormalization:
    def test_uuid_strings_normalize_everywhere(self) -> None:
        structure = {
            "run_id": "3f6f5790-9cf1-4e0f-a7c4-2dcd2b8c9a01",
            "nested": [{"operation_id": "0b6f1e34-aaaa-4bbb-8ccc-ddddeeeeffff"}],
        }
        normalized = normalize(structure)
        assert normalized == {
            "run_id": "<uuid>",
            "nested": [{"operation_id": "<uuid>"}],
        }

    def test_rfc3339_timestamps_normalize(self) -> None:
        assert normalize({"intent_at": "2026-12-24T01:02:03.456789+00:00"}) == {
            "intent_at": "<timestamp>"
        }
        assert normalize({"at": "2026-12-24T01:02:03Z"}) == {"at": "<timestamp>"}

    def test_plain_strings_survive(self) -> None:
        assert normalize({"state": "applied", "n": 3, "flag": True}) == {
            "state": "applied",
            "n": 3,
            "flag": True,
        }

    def test_observation_canonical_normalizes_journal_identity(self) -> None:
        observation = _observation(
            journal={
                "version": 3,
                "operations": [
                    {
                        "operation_id": "3f6f5790-9cf1-4e0f-a7c4-2dcd2b8c9a01",
                        "intent_at": "2026-12-24T01:02:03+00:00",
                        "state": "applied",
                    }
                ],
            }
        )
        canonical = observation.canonical()
        operation = canonical["journal"]["operations"][0]
        assert operation["operation_id"] == "<uuid>"
        assert operation["intent_at"] == "<timestamp>"
        assert operation["state"] == "applied"
