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

"""Frozen-model behavior and digest parity of the generated Python mirror."""

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from kimera.domain.operation_registry import (
    OPERATION_REGISTRY,
    REGISTRY_DOCUMENT_SHA256,
    AssertionResult,
    OperationMetadata,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
REGISTRY_JSON = REPO_ROOT / "controller" / "operations" / "registry.v1.json"
PROJECTION_GOLDEN = (
    REPO_ROOT / "controller" / "operations" / "testdata" / "metadata-projection.json"
)


def test_document_hash_matches_embedded_bytes() -> None:
    digest = hashlib.sha256(REGISTRY_JSON.read_bytes()).hexdigest()
    assert REGISTRY_DOCUMENT_SHA256 == digest
    assert OPERATION_REGISTRY.registry_document_sha256 == digest


def test_assertion_result_vocabulary_exact() -> None:
    assert {member.value for member in AssertionResult} == {
        "PASS",
        "FAIL",
        "INCONCLUSIVE",
        "UNAVAILABLE",
        "ERROR",
    }


def test_mirror_entries_exactly_registered_operations() -> None:
    assert [entry.operation_type for entry in OPERATION_REGISTRY.entries] == [
        "admission_dry_run",
        "assess_namespace",
        "host_namespace_assessment",
        "limits_assessment",
        "permission_probe",
    ]


def test_frozen_models_reject_mutation() -> None:
    entry = OPERATION_REGISTRY.entries[0]
    with pytest.raises(ValidationError):
        entry.operation_type = "mutated"
    with pytest.raises(ValidationError):
        OPERATION_REGISTRY.registry_revision = 2


def test_mirror_equals_go_projection_golden() -> None:
    """Every mirrored parameter spec, output fact and assertion metadata row equals the
    deterministic Go metadata projection, proven through the checked-in golden artifact."""
    golden = json.loads(PROJECTION_GOLDEN.read_text(encoding="utf-8"))
    assert OPERATION_REGISTRY.registry_revision == golden["registry_revision"]
    assert OPERATION_REGISTRY.registry_document_sha256 == golden["registry_document_sha256"]
    assert list(OPERATION_REGISTRY.risk_order) == golden["risk_order"]
    assert set(OPERATION_REGISTRY.assertion_results) == set(golden["assertion_results"])
    assert set(OPERATION_REGISTRY.mutation_families) == set(golden["mutation_families"])
    assert set(OPERATION_REGISTRY.effect_actions) == set(golden["effect_actions"])
    assert set(OPERATION_REGISTRY.denied_effect_actions) == set(golden["denied_effect_actions"])

    golden_entries = {entry["operation_type"]: entry for entry in golden["entries"]}
    assert set(golden_entries) == {entry.operation_type for entry in OPERATION_REGISTRY.entries}
    for entry in OPERATION_REGISTRY.entries:
        want = golden_entries[entry.operation_type]
        assert entry.operation_class == want["operation_class"]
        assert entry.recipe_visible == want["recipe_visible"]
        assert entry.risk == want["risk"]
        assert entry.description == want["description"]
        assert entry.target.kind == want["target"]["kind"]
        assert list(entry.target.workload_kinds) == want["target"]["workload_kinds"]
        assert _parameters(entry) == want["parameters"]
        assert _facts(entry) == want["output_facts"]
        assert _assertions(entry) == want["output_assertions"]
        assert entry.output_limit.max_bytes == want["output_limit"]["max_bytes"]
        assert entry.output_limit.max_assertions == want["output_limit"]["max_assertions"]
        assert entry.output_limit.max_evidence_refs == want["output_limit"]["max_evidence_refs"]


def _parameters(entry: OperationMetadata) -> list[dict[str, Any]]:
    out = []
    for parameter in sorted(entry.parameters, key=lambda item: item.name):
        row: dict[str, Any] = {
            "name": parameter.name,
            "type": parameter.type,
            "required": parameter.required,
        }
        if parameter.values is not None:
            row["values"] = sorted(parameter.values)
        if parameter.min_value is not None:
            row["min"] = parameter.min_value
        if parameter.max_value is not None:
            row["max"] = parameter.max_value
        if parameter.min_items is not None:
            row["min_items"] = parameter.min_items
        if parameter.max_items is not None:
            row["max_items"] = parameter.max_items
        if parameter.exact_items is not None:
            row["exact_items"] = sorted(parameter.exact_items)
        if parameter.max_length is not None:
            row["max_length"] = parameter.max_length
        out.append(row)
    return out


def _facts(entry: OperationMetadata) -> list[dict[str, Any]]:
    out = []
    for fact in sorted(entry.output_facts, key=lambda item: item.key):
        row: dict[str, Any] = {
            "key": fact.key,
            "type": fact.type,
            "provenance": fact.provenance,
        }
        if fact.values is not None:
            row["values"] = sorted(fact.values)
        if fact.max_items is not None:
            row["max_items"] = fact.max_items
        out.append(row)
    return out


def _assertions(entry: OperationMetadata) -> list[dict[str, Any]]:
    out = []
    for assertion in sorted(entry.output_assertions, key=lambda item: item.id):
        out.append(
            {
                "id": assertion.id,
                "fact_key": assertion.fact_key,
                "comparator": assertion.comparator,
                "want": assertion.want,
            }
        )
    return out
