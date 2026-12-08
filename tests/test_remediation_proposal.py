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

import hashlib
import json
from copy import deepcopy
from importlib.resources import files
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

FIXTURE = Path(__file__).parent / "fixtures" / "remediation_proposal" / "cases.json"


def _wire() -> dict[str, Any]:
    records: dict[str, Any] = json.loads(FIXTURE.read_bytes())
    return records


def _draft(name: str) -> dict[str, Any]:
    from kimera.domain.remediation_proposal import assessment_observation

    wire = _wire()
    report = FIXTURE.with_name(wire["assessment"]).read_bytes()
    recommendations = []
    for key in wire["cases"][name]:
        advice = wire["recommendations"][key]
        evidence = [
            assessment_observation(report, index).model_dump() for index in advice["evidence"]
        ]
        recommendations.append(advice | {"evidence": evidence})
    return {**wire["proposal"], "recommendations": recommendations}


def test_preserve_independent_recommendations() -> None:
    from kimera.domain.evidence_graph import ProviderRef, WorkloadRevision
    from kimera.domain.remediation_proposal import RemediationProposal, assessment_observation

    draft = _draft("agreeing")
    proposal = RemediationProposal.model_validate(draft)
    assert proposal.status == "NEEDS_REVIEW"
    assert isinstance(proposal.revision, WorkloadRevision)
    assert isinstance(proposal.finding, ProviderRef)
    assert (
        proposal.change == proposal.recommendations[0].change == proposal.recommendations[1].change
    )
    assert [r.supporting_evidence for r in proposal.review.advice] == [(0,), (0,)]
    assert proposal.review.supporting_recommendations == (0, 1)
    assert proposal.review.conflicts == ()
    assert not any(r.uncertainties for r in proposal.review.advice)
    raw = FIXTURE.with_name(_wire()["assessment"]).read_bytes()
    report = json.loads(raw)
    assert hashlib.sha256(raw).hexdigest() == _wire()["assessment_producer"]["sha256"]
    for i, advice in enumerate(proposal.recommendations):
        record = report["observations"][i]
        ref = advice.evidence[0]
        assert ref.report_sha256 == hashlib.sha256(raw).hexdigest()
        assert ref.report_version == "multi-provider-assessment:v1"
        assert ref.index == i and ref.as_of == proposal.as_of and ref.current
        assert ref.observation.scope.model_dump(mode="json") == record["scope"]
        assert ref.observation.ref.model_dump() == record["ref"]
        assert ref.observation.confidence == record["confidence"] == advice.confidence
        assert ref.observation.observed_at == advice.observed_at
        assert advice.observed_at is not None and advice.source == record["ref"]["source"]
    assert [r.confidence for r in proposal.recommendations] == [None, 0]
    assert (
        assessment_observation(raw + b"\n", 0).report_sha256
        != proposal.recommendations[0].evidence[0].report_sha256
    )
    for index in (-1, len(report["observations"]), True):
        with pytest.raises(ValueError):
            assessment_observation(raw, index)
    for field in _wire()["proposal"]:
        assert proposal.model_dump(mode="json")[field] == draft[field]


def test_expose_conflicting_advice() -> None:
    from kimera.domain.remediation_proposal import RemediationProposal, assessment_observation

    draft = _draft("conflicting")
    proposal = RemediationProposal.model_validate(draft)
    assert proposal.status == "NEEDS_REVIEW" and proposal.review.conflicts == ((0, 1),)
    assert proposal.review.supporting_recommendations == (0,)
    assert [r.change.desired_state for r in proposal.recommendations if r.change] == [
        "Version 3.2",
        "Version 2.9 LTS",
    ]
    assert [r.evidence[0].observation.ref.native_id for r in proposal.recommendations] == [
        "finding-7",
        "row-9",
    ]
    assert [r.supporting_evidence for r in proposal.review.advice] == [(0,), (0,)]
    draft["recommendations"][1]["change"]["subject"] = "another-library"
    assert not RemediationProposal.model_validate(draft).review.conflicts
    raw = FIXTURE.with_name(_wire()["assessment"]).read_bytes()
    evidence = assessment_observation(raw, 4)
    assert evidence.opposing_indices == (3,)
    draft["recommendations"][1]["evidence"] = [evidence]
    assessment = RemediationProposal.model_validate(draft).review.advice[1]
    assert not assessment.supporting_evidence
    assert any("conflict" in reason for reason in assessment.uncertainties)


def test_distinguish_stale_evidence() -> None:
    from kimera.domain.remediation_proposal import RemediationProposal

    expired = RemediationProposal.model_validate(_draft("stale"))
    assert not expired.review.advice[0].supporting_evidence
    assert any("expired" in reason for reason in expired.review.advice[0].uncertainties)
    for path, key, value, reason in [
        ((), "expires_at", expired.as_of, "expired"),
        ((), "created_at", "2026-10-28T08:31:00Z", "future"),
        (("recommendations", 0), "observed_at", "2026-10-28T08:31:00Z", "future"),
        (("recommendations", 0, "target", "workload"), "rollout_revision", "18", "revision"),
        (("recommendations", 0, "target", "workload"), "cluster", "other", "revision"),
        (("recommendations", 0, "evidence", 0), "as_of", "2026-10-28T08:31:00Z", "future"),
        (
            ("recommendations", 0, "evidence", 0, "observation"),
            "valid_until",
            expired.as_of,
            "expired",
        ),
        (
            ("recommendations", 0, "evidence", 0, "observation", "scope"),
            "end",
            expired.as_of,
            "expired",
        ),
    ]:
        draft = _draft("agreeing")
        node: Any = draft
        for part in path:
            node = node[part]
        node[key] = value
        proposal = RemediationProposal.model_validate(draft)
        decision = proposal.review.advice[0]
        assert not decision.supporting_evidence, (path, key)
        assert any(reason in r for r in (*decision.uncertainties, *proposal.review.uncertainties))
        assert proposal.recommendations[0].evidence[0].observation.ref.native_id == "finding-7"


def test_keep_incomplete_proposals_reviewable() -> None:
    from kimera.domain.remediation_proposal import RemediationProposal

    proposal = RemediationProposal.model_validate(_draft("incomplete"))
    assert proposal.status == "NEEDS_REVIEW" and not proposal.review.advice[0].supporting_evidence
    reasons = " ".join(proposal.review.advice[0].uncertainties)
    assert "fix" in reasons and "source_version" in reasons and "claim" in reasons
    for key, value in (
        ("evidence", []),
        ("source", None),
        ("source_version", None),
        ("observed_at", None),
        ("target", None),
        ("finding", None),
    ):
        draft = _draft("agreeing")
        draft["recommendations"][0][key] = value
        review = RemediationProposal.model_validate(draft).review.advice[0]
        assert not review.supporting_evidence and review.uncertainties, key
    for key, observation_value in (
        ("claim", "topology"),
        ("claim", "trace"),
        ("assertion", "ABSENT"),
        ("coverage", "PARTIAL"),
        ("subject", "another issue"),
        ("observed_at", None),
    ):
        draft = _draft("agreeing")
        draft["recommendations"][0]["evidence"][0]["observation"][key] = observation_value
        assert not RemediationProposal.model_validate(draft).review.advice[0].supporting_evidence
    draft = _draft("agreeing")
    draft["recommendations"][0]["finding"]["environment"] = "another-catalog"
    assert not RemediationProposal.model_validate(draft).review.advice[0].supporting_evidence
    for branch in ("ref", "scope"):
        draft = _draft("agreeing")
        record = draft["recommendations"][0]["evidence"][0]["observation"]
        ref = record[branch] if branch == "ref" else record["scope"]["target"]
        ref["environment"] = "unrelated-tenant"
        assert not RemediationProposal.model_validate(draft).review.advice[0].supporting_evidence
    draft = _draft("agreeing") | {"recommendations": [], "owner": None, "confidence": None}
    empty = RemediationProposal.model_validate(draft)
    assert empty.status == "NEEDS_REVIEW"
    assert all(
        term in " ".join(empty.review.uncertainties)
        for term in ("owner", "recommendations", "confidence")
    )
    with pytest.raises(ValidationError):
        RemediationProposal.model_validate(empty.model_dump() | {"review": proposal.review})
    draft = _draft("agreeing")
    copied = deepcopy(draft["recommendations"][0]["evidence"][0])
    copied["observation"]["ref"]["environment"] = "elsewhere"
    draft["recommendations"][1]["evidence"].append(copied)
    with pytest.raises(ValidationError, match="inconsistent copies"):
        RemediationProposal.model_validate(draft)


def test_round_trip_provider_extensions() -> None:
    from kimera.domain.remediation_proposal import ProviderExtension, RemediationProposal

    proposal = RemediationProposal.model_validate(_draft("agreeing"))
    restored = RemediationProposal.model_validate_json(proposal.model_dump_json())
    assert restored == proposal
    native = restored.recommendations[0].extension
    expected = _wire()["recommendations"]["dynatrace"]["extension"]
    assert native.model_dump(mode="json") == expected
    assert restored.recommendations[1].source == "osv"
    schema_file = files("kimera.domain").joinpath("schemas/remediation-provider-extension.json")
    schema = json.loads(schema_file.read_bytes())
    assert schema == ProviderExtension.model_json_schema()
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    assert validator.is_valid(expected)
    for invalid_id in (" ", "x\0y"):
        invalid = expected | {"fix": expected["fix"] | {"native_id": invalid_id}}
        assert not validator.is_valid(invalid)
        with pytest.raises(ValidationError):
            ProviderExtension.model_validate(invalid)
    for extra in ("apply", "execute", "patch", "shell", "authorized", "raw"):
        assert not validator.is_valid(expected | {extra: "opaque text"})
        with pytest.raises(ValidationError):
            ProviderExtension.model_validate(expected | {extra: "opaque text"})
        for path in (
            (),
            ("change",),
            ("recommendations", 0),
            ("recommendations", 0, "extension", "fix"),
        ):
            draft = deepcopy(proposal.model_dump(mode="json"))
            node: Any = draft
            for key in path:
                node = node[key]
            node[extra] = True
            with pytest.raises(ValidationError):
                RemediationProposal.model_validate(draft)
    with pytest.raises(ValidationError):
        RemediationProposal.model_validate(_draft("agreeing") | {"status": "VERIFIED"})
