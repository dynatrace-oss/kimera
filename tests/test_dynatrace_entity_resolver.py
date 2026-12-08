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

from __future__ import annotations

import json
from itertools import permutations
from pathlib import Path
from typing import TYPE_CHECKING, TypedDict

import pytest
from pydantic import ValidationError

from kimera.domain.workload_identity import WorkloadIdentity

if TYPE_CHECKING:
    from kimera.container.integrations.dynatrace.entity_resolver import (
        EntityObservation,
        EntityResolution,
    )


class Fixture(TypedDict):
    workload: dict[str, object]
    observation: dict[str, object]
    variants: dict[str, dict[str, object]]


FIXTURE: Fixture = json.loads(
    (Path(__file__).parent / "fixtures" / "dynatrace" / "entity_mapping.json").read_bytes()
)
WORKLOAD = WorkloadIdentity.model_validate(FIXTURE["workload"])
REQUIRED = (
    "cluster",
    "namespace",
    "workload_kind",
    "workload_name",
    "workload_uid",
    "pod_uid",
    "container_name",
)


def _record(*variants: str, **fields: object) -> EntityObservation:
    from kimera.container.integrations.dynatrace.entity_resolver import EntityObservation

    record = FIXTURE["observation"].copy()
    for variant in variants:
        record.update(FIXTURE["variants"][variant])
    return EntityObservation.model_validate(record | fields)


def _resolve(
    *records: EntityObservation,
    workload: WorkloadIdentity = WORKLOAD,
    environment: str = "tenant-east",
) -> EntityResolution:
    from kimera.container.integrations.dynatrace.entity_resolver import resolve_entity

    return resolve_entity(workload, environment=environment, observations=iter(records))


def test_same_name_in_two_clusters() -> None:
    local, west = _record(), _record("other_environment")
    result = _resolve(west, _record("other_cluster"), local)
    assert result.status == "resolved" and result.selected == local.ref
    (candidate,) = result.candidates
    assert [support.observation for support in candidate.evidence] == [local]
    assert _resolve(local, west, environment=west.ref.environment).selected == west.ref
    assert _resolve(local, environment=local.ref.environment.upper()).status == "missing"


def test_rolling_deployment() -> None:
    current = _record(valid_until=None)
    result = _resolve(_record("future"), _record("overlapping_pod"), _record("expired"), current)
    assert result.selected == current.ref
    (support,) = result.candidates[0].evidence
    assert support.observation == current
    assert support.image_verified
    assert not support.missing_required and not support.missing_optional


def test_recreated_workload() -> None:
    result = _resolve(_record("predecessor"))
    assert (result.status, result.selected, result.candidates) == ("missing", None, ())


def test_multi_container_pod() -> None:
    main = _record()
    rows = (main, _record("other_image"), _record("sidecar"), _record(pod_name="other-pod"))
    for order in permutations(rows):
        result = _resolve(*order)
        assert result.selected == main.ref
        assert [support.observation for support in result.candidates[0].evidence] == [main]


def test_unknown_image_digest() -> None:
    unknown = WorkloadIdentity.model_validate(FIXTURE["workload"] | {"image_id": "opaque"})
    assert "@" in unknown.declared_image and unknown.registry_digest is None
    for workload, row in (
        (WORKLOAD, _record("unknown_image")),
        (unknown, _record()),
        (unknown, _record("unknown_image")),
    ):
        result = _resolve(row, workload=workload)
        assert result.status == "resolved" and result.selected == row.ref
        (support,) = result.candidates[0].evidence
        assert support.observation == row and not support.image_verified
        expected = ("registry_digest",) if row.registry_digest is None else ()
        assert support.missing_optional == expected
    # Conflicting provider digests cannot verify an opaque runtime ID.
    two = _resolve(_record(), _record("other_image"), workload=unknown)
    assert two.selected == _record().ref and len(two.candidates[0].evidence) == 2
    assert not any(support.image_verified for support in two.candidates[0].evidence)


def test_missing_entity() -> None:
    no_anchor = _record(cluster=None, namespace=None, workload_uid=None, pod_uid=None)
    for records in ((), (_record("predecessor"), _record("other_image")), (no_anchor,)):
        result = _resolve(*records)
        assert (result.status, result.selected, result.candidates) == ("missing", None, ())
    for field in REQUIRED:
        mismatch = _record(**{field: f"{getattr(WORKLOAD, field)}-suffix"})
        assert _resolve(mismatch).status == "missing"


def test_multiple_candidates() -> None:
    full, second, repeat = _record(), _record("other_entity"), _record("second_report")
    for other in (second, _record("other_entity", "incomplete")):
        baseline = _resolve(full, repeat, other)
        assert baseline.status == "ambiguous" and baseline.selected is None
        assert [candidate.ref for candidate in baseline.candidates] == [full.ref, other.ref]
        for order in permutations((full, repeat, other)):
            assert _resolve(*order) == baseline
    for field in REQUIRED:
        partial = _resolve(_record(**{field: None}))
        assert partial.status == "ambiguous" and partial.selected is None
        assert partial.candidates[0].evidence[0].missing_required == (field,)
    partials = _resolve(_record("incomplete"), _record(container_name=None))
    assert partials.selected is None and len(partials.candidates[0].evidence) == 2
    repeated = _resolve(full, repeat, full, _record("incomplete"))
    assert repeated.status == "resolved" and repeated.selected == full.ref
    evidence = repeated.candidates[0].evidence
    assert [support.observation for support in evidence].count(full) == 2
    assert {support.observation for support in evidence} == {full, repeat, _record("incomplete")}
    second_report = next(support for support in evidence if support.observation == repeat)
    assert not second_report.missing_required
    assert second_report.missing_optional == ("pod_name", "registry_digest")
    assert not second_report.image_verified


def test_malformed_observations_and_scope_are_rejected() -> None:
    ref = _record().ref.model_dump()
    for field, value in (
        ("unexpected", True),
        ("source", "other"),
        ("ref", ref | {"source": "other"}),
        ("ref", ref | {"native_id": " "}),
        ("ref", ref | {"environment": ""}),
        ("workload_uid", " \t"),
        ("pod_name", 7),
        ("container_name", "api\0log"),
        ("registry_digest", "sha256:abc"),
        ("registry_digest", WORKLOAD.image_id),
        ("valid_from", "2026-01-08T10:00:00"),
        ("valid_until", FIXTURE["observation"]["valid_from"]),
        ("confidence", 1.1),
    ):
        with pytest.raises(ValidationError):
            _record(**{field: value})
    for environment in ("", " ", "tenant\0east"):
        with pytest.raises(ValidationError):
            _resolve(environment=environment)
    with pytest.raises(ValidationError):
        _resolve(_record("other_environment").model_copy(update={"registry_digest": "bad"}))
