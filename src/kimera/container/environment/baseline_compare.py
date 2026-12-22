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

from typing import Any

from pydantic import BaseModel, ConfigDict

from kimera.domain.baseline import BaselineDifference, DifferenceKind

from .baseline_capture import Baseline, ObjectReference, extract_desired_state
from .object_state import live_object_key, reference_key

_MISSING = object()


class BaselineComparison(BaseModel):
    """Semantic baseline comparison result."""

    model_config = ConfigDict(frozen=True)

    matches: bool
    differences: tuple[BaselineDifference, ...] = ()


def compare_baseline(baseline: Baseline, live_objects: list[dict[str, Any]]) -> BaselineComparison:
    """Compare typed desired state and identity evidence against live objects."""
    live_index = {
        live_object_key(kubernetes_object): kubernetes_object for kubernetes_object in live_objects
    }
    differences: list[BaselineDifference] = []
    for snapshot in baseline.snapshots:
        object_ref = snapshot.object_ref
        live = live_index.get(reference_key(object_ref))
        if live is None:
            differences.append(
                BaselineDifference(
                    object_ref=object_ref,
                    field_path="",
                    kind=DifferenceKind.MISSING_OBJECT,
                )
            )
            continue
        metadata_value = live.get("metadata")
        metadata: dict[str, Any] = metadata_value if isinstance(metadata_value, dict) else {}
        live_uid = metadata.get("uid")
        if live_uid != object_ref.uid:
            differences.append(
                BaselineDifference(
                    object_ref=object_ref,
                    field_path="/metadata/uid",
                    kind=DifferenceKind.UID_CHANGED,
                )
            )
        try:
            live_state = extract_desired_state(live)
        except ValueError:
            differences.append(
                BaselineDifference(
                    object_ref=object_ref,
                    field_path="",
                    kind=DifferenceKind.FIELD_CHANGED,
                )
            )
            continue
        differences.extend(_diff_values(object_ref, snapshot.desired_state, live_state, ""))
    return BaselineComparison(matches=not differences, differences=tuple(differences))


def desired_state_differences(
    baseline: Baseline, live_objects: list[dict[str, Any]]
) -> tuple[BaselineDifference, ...]:
    """Return only typed desired-state differences, excluding identity evidence."""
    return tuple(
        difference
        for difference in compare_baseline(baseline, live_objects).differences
        if difference.field_path != "/metadata/uid"
    )


def _diff_values(
    object_ref: ObjectReference,
    expected: Any,
    actual: Any,
    path: str,
) -> list[BaselineDifference]:
    if isinstance(expected, dict) and isinstance(actual, dict):
        differences: list[BaselineDifference] = []
        for key in sorted(set(expected) | set(actual), key=str):
            child_path = f"{path}/{_escape_pointer(str(key))}"
            expected_child = expected.get(key, _MISSING)
            actual_child = actual.get(key, _MISSING)
            if expected_child is _MISSING or actual_child is _MISSING:
                differences.append(
                    BaselineDifference(
                        object_ref=object_ref,
                        field_path=child_path,
                        kind=DifferenceKind.FIELD_CHANGED,
                    )
                )
                continue
            differences.extend(_diff_values(object_ref, expected_child, actual_child, child_path))
        return differences
    if isinstance(expected, list) and isinstance(actual, list):
        differences = []
        shared = min(len(expected), len(actual))
        for index in range(shared):
            differences.extend(
                _diff_values(object_ref, expected[index], actual[index], f"{path}/{index}")
            )
        if len(expected) != len(actual):
            boundary = min(len(expected), len(actual))
            differences.append(
                BaselineDifference(
                    object_ref=object_ref,
                    field_path=f"{path}/{boundary}",
                    kind=DifferenceKind.FIELD_CHANGED,
                )
            )
        return differences
    if expected != actual:
        return [
            BaselineDifference(
                object_ref=object_ref,
                field_path=path or "/",
                kind=DifferenceKind.FIELD_CHANGED,
            )
        ]
    return []


def _escape_pointer(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")
