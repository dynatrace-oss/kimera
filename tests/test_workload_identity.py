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

import json
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, TypedDict

import pytest

if TYPE_CHECKING:
    from kimera.domain.workload_identity import WorkloadIdentity


class ObservationCase(TypedDict):
    fields: dict[str, str]
    digest: str


class Examples(TypedDict):
    base: dict[str, str]
    observations: dict[str, ObservationCase]
    replacement_uids: dict[str, str]
    invalid_fields: dict[str, str]
    pinned_image: str
    unknown_digest: None
    absent_digest: dict[str, str | None]
    pullable_image_id: dict[str, ObservationCase]


EXAMPLES: Examples = json.loads(
    (Path(__file__).parent / "fixtures" / "workload_identity.json").read_text(encoding="utf-8")
)


def _observe(fields: Mapping[str, str | None]) -> "WorkloadIdentity":
    from kimera.domain.workload_identity import WorkloadIdentity

    return WorkloadIdentity.model_validate({**EXAMPLES["base"], **fields})


def _check_case(case: ObservationCase) -> "WorkloadIdentity":
    observation = _observe(case["fields"])
    assert observation.model_dump(mode="json") == EXAMPLES["base"] | case["fields"]
    assert observation.registry_digest == case["digest"]
    return observation


def test_multi_container_pod() -> None:
    cases = EXAMPLES["observations"]
    main = _check_case(cases["ledger"])
    sidecar = _check_case(cases["sidecar"])
    assert main.pod_uid == sidecar.pod_uid
    assert main.workload_uid == sidecar.workload_uid
    assert main.observed_at == sidecar.observed_at
    assert main.container_name != sidecar.container_name
    assert main.image_id != sidecar.image_id
    for field, uid in EXAMPLES["replacement_uids"].items():
        other = _observe(cases["ledger"]["fields"] | {field: uid})
        assert getattr(other, field) == uid
        assert other != main


@pytest.mark.parametrize("field", EXAMPLES["invalid_fields"])
def test_invalid_observation(field: str) -> None:
    with pytest.raises(ValueError, match=field):
        _observe({field: EXAMPLES["invalid_fields"][field]})


def test_tag_drift() -> None:
    cases = EXAMPLES["observations"]
    before = _check_case(cases["ledger"])
    after = _check_case(cases["later"])
    assert before.declared_image == after.declared_image
    assert before.registry_digest != after.registry_digest
    assert before.observed_at < after.observed_at
    for field in ("observed_at", "image_id", "registry_digest"):
        with pytest.raises((AttributeError, ValueError)):
            setattr(before, field, getattr(after, field))


@pytest.mark.parametrize("name", EXAMPLES["absent_digest"])
def test_absent_digest(name: str) -> None:
    image_id = EXAMPLES["absent_digest"][name]
    pinned = {"declared_image": EXAMPLES["pinned_image"]}
    observation = _observe({**pinned, "image_id": image_id})
    assert observation.image_id == image_id
    assert observation.declared_image == pinned["declared_image"]
    assert observation.registry_digest == EXAMPLES["unknown_digest"]
    if image_id is None:
        assert _observe(pinned) == observation


@pytest.mark.parametrize("name", EXAMPLES["pullable_image_id"])
def test_pullable_image_id(name: str) -> None:
    case = EXAMPLES["pullable_image_id"][name]
    fields = case["fields"] | {"declared_image": EXAMPLES["pinned_image"]}
    _check_case({"fields": fields, "digest": case["digest"]})
    with pytest.raises(ValueError, match="registry_digest"):
        _observe(fields | {"registry_digest": case["digest"]})
