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
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

FIXTURE = Path(__file__).parent / "fixtures" / "evidence_graph.json"


def _wire() -> dict[str, Any]:
    records: dict[str, Any] = json.loads(FIXTURE.read_text(encoding="utf-8"))
    return records


def test_typed_evidence_records() -> None:
    from kimera.domain.evidence_graph import EvidenceGraph, EvidenceNode, TemporalEdge

    wire = _wire()
    node, edge = wire["nodes"][1], wire["edges"][0]
    kinds = (
        "cluster namespace workload container image package vulnerability exposure "
        "security_control runtime_event dynatrace_entity validation_run operation finding"
    ).split()
    for kind in kinds:
        assert EvidenceNode.model_validate(node | {"kind": kind}).kind.value == kind
    for model, record, key in ((EvidenceNode, node, "node_id"), (TemporalEdge, edge, "edge_id")):
        with pytest.raises(ValidationError, match="frozen"):
            setattr(model.model_validate(record), key, "new-key")
        for field in ("observed_at", "valid_from", "source", "source_version", "confidence"):
            with pytest.raises(ValidationError):
                model.model_validate({k: v for k, v in record.items() if k != field})
        for field, value in (
            ("kind", "unspecified"),
            ("observed_at", "2026-03-08T06:00:00"),
            ("valid_until", record["valid_from"]),
            ("valid_until", "2025-01-01T00:00:00Z"),
            ("source_version", " "),
            ("confidence", float("nan")),
            ("confidence", float("inf")),
            ("confidence", -0.01),
            ("confidence", 1.01),
        ):
            with pytest.raises(ValidationError):
                model.model_validate(record | {field: value})
    for records in ("nodes", "edges"):
        with pytest.raises(ValidationError, match="duplicate"):
            EvidenceGraph.model_validate(wire | {records: [*wire[records], wire[records][0]]})
    image = node | {"node_id": "image", "kind": "image", "workload": None}
    package = node | {"node_id": "package", "kind": "package", "workload": None}
    contains = edge | {"kind": "contains", "source_id": "image", "target_id": "package"}
    graph = EvidenceGraph.model_validate({"nodes": [image, package], "edges": [contains]})
    assert graph.edges[0].kind.value == "contains"


def test_five_providers_describe_one_workload_revision() -> None:
    from kimera.domain.evidence_graph import EvidenceGraph

    wire = _wire()
    graph = EvidenceGraph.model_validate_json(FIXTURE.read_bytes())
    by_id = {node.node_id: node for node in graph.nodes}
    records = [by_id[edge.source_id] for edge in graph.edges if edge.target_id == "revision-17"]
    assert {node.source for node in records} == {
        "kubernetes",
        "trivy",
        "kubescape",
        "falco",
        "dynatrace",
    }
    assert [node.ref.model_dump() for node in records] == [n["ref"] for n in wire["nodes"][1:6]]
    trivy, kubescape, dynatrace = records[1], records[2], records[4]
    assert trivy.ref.native_id == kubescape.ref.native_id and trivy.ref != kubescape.ref
    assert dynatrace.ref.environment == "tenant-east"
    copy = dynatrace.model_dump() | {"node_id": "other-tenant"}
    copy["ref"] = copy["ref"] | {"environment": "tenant-west"}
    repeat = trivy.model_dump() | {"node_id": "repeat"}
    extended = EvidenceGraph.model_validate(wire | {"nodes": [*wire["nodes"], copy, repeat]})
    assert extended.nodes[-2].ref != dynatrace.ref
    assert extended.nodes[-1].ref == trivy.ref


def test_stale_observations_cannot_attach_to_a_later_revision() -> None:
    from kimera.domain.evidence_graph import EvidenceGraph

    wire = _wire()
    old, source = wire["nodes"][:2]
    edge = wire["edges"][0]
    boundary = old["valid_until"]
    later = old | {
        "node_id": "revision-18",
        "workload": old["workload"] | {"rollout_revision": "18"},
        "observed_at": boundary,
        "valid_from": boundary,
        "valid_until": None,
    }
    replacement = later | {
        "node_id": "replacement",
        "workload": later["workload"] | {"workload_uid": "replacement-uid"},
    }

    def graph(provider: dict[str, Any], link: dict[str, Any] | None) -> EvidenceGraph:
        return EvidenceGraph.model_validate(
            {"nodes": [old, later, replacement, provider], "edges": [link] if link else []}
        )

    assert graph(source, edge).edges[0].target_id == old["node_id"]
    open_source = source | {
        "workload": later["workload"],
        "valid_from": boundary,
        "observed_at": boundary,
        "valid_until": None,
    }
    open_edge = edge | {
        "target_id": later["node_id"],
        "observed_at": boundary,
        "valid_from": boundary,
        "valid_until": None,
    }
    assert graph(open_source, open_edge).edges[0].valid_until is None
    unresolved = source | {"workload": source["workload"] | {"rollout_revision": None}}
    assert graph(unresolved, None).nodes[-1].workload is not None
    for provider, link in (
        (unresolved, edge),
        (source | {"workload": None}, edge),
        (source | {"workload": later["workload"]}, edge),
        (source | {"workload": source["workload"] | {"cluster": "other"}}, edge),
        (open_source, open_edge | {"target_id": replacement["node_id"]}),
        (open_source, open_edge | {"target_id": old["node_id"]}),
        (source, edge | {"kind": "contains"}),
        (source, edge | {"source_id": old["node_id"]}),
        (source, edge | {"target_id": "missing"}),
        (source, edge | {"observed_at": boundary}),
        (source, edge | {"valid_until": None}),
        (source, edge | {"valid_from": "2026-03-08T05:59:59Z"}),
        (source | {"valid_until": "2026-03-08T06:30:00Z"}, edge),
        (source | {"valid_until": None}, edge | {"valid_until": None}),
        (source | {"observed_at": boundary, "valid_until": None}, edge),
    ):
        with pytest.raises(ValidationError):
            graph(provider, link)


def test_retention_must_be_explicit() -> None:
    from kimera.domain.evidence_graph import EvidenceBundle, EvidenceGraph

    wire = _wire()
    bundle = wire["bundles"][0]
    valid = EvidenceBundle.model_validate(bundle)
    assert valid.object_ref.version_id == "version-7"
    assert (valid.expires_at - valid.stored_at).days == 7
    assert len(valid.provider_refs) == 5
    for path, invalid in (
        (("retention_days",), 0),
        (("retention_days",), -1),
        (("lifecycle",), None),
        (("lifecycle", "versioning_enabled"), False),
        (("lifecycle", "current_days"), 9),
        (("lifecycle", "noncurrent_days"), 8),
        (("lifecycle", "prefix"), "different/"),
        (("lifecycle", "bucket"), "different"),
        (("object_ref", "version_id"), "null"),
        (("object_ref", "version_id"), None),
        (("object_ref", "version_id"), " "),
        (("object_ref", "storage_type"), "inline"),
        (("sha256",), "bad"),
        (("expires_at",), "2026-03-15T06:00:00Z"),
        (("redaction",), "maybe"),
        (("provider_refs",), []),
        (("raw_payload",), "body"),
        (("credential",), "key"),
    ):
        changed = deepcopy(bundle)
        obj = changed if len(path) == 1 else changed[path[0]]
        obj[path[-1]] = invalid
        with pytest.raises(ValidationError):
            EvidenceBundle.model_validate(changed)
    for field in ("retention_days", "lifecycle", "schema_version", "stored_at", "redaction"):
        with pytest.raises(ValidationError):
            EvidenceBundle.model_validate({k: v for k, v in bundle.items() if k != field})
    for non_run in ("kubernetes-17", "not-a-run"):
        with pytest.raises(ValidationError):
            EvidenceGraph.model_validate(wire | {"bundles": [bundle | {"run_id": non_run}]})
