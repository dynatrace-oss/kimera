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

import io
import json
import re
import runpy
from collections.abc import Iterator
from contextlib import contextmanager
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import patch
from urllib.parse import urlsplit

import pytest
from kubernetes.client import ApiClient, Configuration
from urllib3 import HTTPResponse, PoolManager, Timeout

from kimera.container.assessment.multi_provider import assess_multi_provider

if TYPE_CHECKING:
    from kimera.container.integrations.kubescape import RelevancyResult

ROOT = Path(__file__).resolve().parents[1]
PIN = json.loads((ROOT / "tests/fixtures/kubescape/native-match.json").read_text())
MATCH = PIN["payload"]["matches"][0]
API = "spdx.softwarecomposition.kubescape.io/v1beta1"
PREFIX = f"/apis/{API}/namespaces/"
SUMMARY = "apps/vulnerabilitymanifestsummaries/web"
FILTERED = "inventory/vulnerabilitymanifests/rs-web"
IMAGE = "inventory/vulnerabilitymanifests/image"
PROFILE = "apps/containerprofiles/rs-web"
SBOM = "inventory/sbomsyftfiltereds/rs-web"
ROLLUP = "apps/vulnerabilitysummaries/apps"
WLID = "wlid://cluster-east/namespace-apps/deployment-web"
INSTANCE = "apiVersion-apps/v1/namespace-apps/kind-ReplicaSet/name-web-abc/containerName-web"
DIGEST = "sha256:" + "ab" * 32
START = "2023-01-30T06:00:00Z"
END = "2023-01-30T08:00:00Z"
SCAN = PIN["metadata"]["report"]["createdAt"]
CONFIG = Configuration(
    host="https://kubescape.invalid", proxy="", no_proxy="*", api_key={"BearerToken": "replay-only"}
)


def request_values() -> dict[str, Any]:
    return {
        "environment": "east",
        "namespace": "apps",
        "allowed_namespaces": ["apps", "inventory"],
        "summary_name": "web",
        "wlid": WLID,
        "instance_id": INSTANCE,
        "container": "web",
        "image_digest": DIGEST,
        "advisory": MATCH["vulnerability"]["id"],
        "purl": MATCH["artifact"]["purl"],
        "package": MATCH["artifact"]["name"],
        "version": MATCH["artifact"]["version"],
        "read_rollup": True,
        "read_sbom": True,
        "profile_name": "rs-web",
        "capture": {
            "profile_uid": "p",
            "profile_version": "12",
            "manifest_uid": "m",
            "manifest_version": "19",
            "report_created_at": SCAN,
            "start": START,
            "end": END,
        },
    }


def objects() -> dict[str, Any]:
    def obj(key: str, kind: str, **spec: Any) -> dict[str, Any]:
        namespace, _, name = key.split("/")
        return {
            "apiVersion": API,
            "kind": kind,
            "metadata": {"name": name, "namespace": namespace},
            "spec": spec,
        }

    refs = {
        role: {
            "kind": "vulnerabilitymanifests",
            "name": key.split("/")[-1],
            "namespace": "inventory",
        }
        for role, key in [("all", IMAGE), ("relevant", FILTERED)]
    }
    rollup = obj(
        ROLLUP,
        "VulnerabilitySummary",
        vulnerabilitiesRef=[
            {"namespace": "apps", "kind": "vulnerabilitymanifestsummary", "name": "web"},
            {"namespace": "apps", "kind": "vulnerabilitymanifestsummary", "name": "unrelated"},
        ],
    )
    del rollup["metadata"]["namespace"]  # The storage aggregator sets only metadata.name.
    docs = {
        ROLLUP: rollup,
        SUMMARY: obj(
            SUMMARY,
            "VulnerabilityManifestSummary",
            vulnerabilitiesRef=refs,
            severities={"high": {"all": 2, "relevant": 1}},
        ),
        FILTERED: obj(FILTERED, "VulnerabilityManifest", **deepcopy(PIN)),
        IMAGE: obj(IMAGE, "VulnerabilityManifest", **deepcopy(PIN)),
        PROFILE: obj(
            PROFILE,
            "ContainerProfile",
            imageID="example/web@" + DIGEST,
            opens=[{"path": "/lib/native"}],
        ),
        SBOM: obj(SBOM, "SBOMSyftFiltered", syft={"artifacts": [deepcopy(MATCH["artifact"])]}),
    }
    for key in [SUMMARY, FILTERED, IMAGE, PROFILE, SBOM]:
        meta = docs[key]["metadata"]
        meta["annotations"] = {"kubescape.io/image-id": "example/web@" + DIGEST}
        if key != IMAGE:
            meta["annotations"].update(
                {"kubescape.io/wlid": WLID, "kubescape.io/workload-container-name": "web"}
            )
        if key in (FILTERED, SBOM, PROFILE):
            meta["annotations"].update(
                {"kubescape.io/instance-id": INSTANCE, "kubescape.io/completion": "complete"}
            )
        if key in (FILTERED, IMAGE):
            meta["labels"] = {
                "kubescape.io/context": "filtered" if key == FILTERED else "non-filtered"
            }
    docs[FILTERED]["metadata"].update(uid="m", resourceVersion="19")
    docs[PROFILE]["metadata"].update(uid="p", resourceVersion="12")
    docs[PROFILE]["metadata"]["annotations"]["kubescape.io/status"] = "completed"
    docs[IMAGE]["spec"]["metadata"]["withRelevancy"] = False
    return docs


@contextmanager
def transport(docs: dict[str, Any]) -> Iterator[list[str]]:
    calls = []

    def reply(pool: PoolManager, method: str, url: str, **kwargs: Any) -> HTTPResponse:
        assert method == "GET" and kwargs["preload_content"] is False
        assert urlsplit(url).netloc == "kubescape.invalid"
        assert urlsplit(url).path.startswith(PREFIX)
        timeout = kwargs["timeout"]
        assert isinstance(timeout, Timeout) and isinstance(timeout.total, (float, int))
        assert 0 < timeout.total <= 30
        assert not kwargs.get("body")
        assert kwargs["retries"] is False and kwargs["redirect"] is False
        assert kwargs["headers"]["authorization"] == "replay-only"
        key = url.removeprefix(CONFIG.host + PREFIX)
        calls.append(key)
        record = docs[key]
        status = record if type(record) is int else 200
        return HTTPResponse(
            body=io.BytesIO(json.dumps(record).encode()), status=status, preload_content=False
        )

    with patch.object(PoolManager, "request", reply):
        yield calls


def replay(docs: dict[str, Any], args: dict[str, Any]) -> tuple["RelevancyResult", list[str]]:
    from kimera.container.integrations.kubescape import RelevancyRequest, read_relevancy

    with transport(docs) as calls:
        result = read_relevancy(CONFIG, RelevancyRequest.model_validate(args))
    return result, calls


def test_attribute_a_filtered_match() -> None:
    docs = objects()
    result, calls = replay(docs, request_values())
    assert set(calls) == {SUMMARY, ROLLUP, IMAGE, FILTERED, PROFILE, SBOM}
    assert len(calls) == len(set(calls))
    assert result.learning == "COMPLETE" and not result.gaps
    report = assess_multi_provider(as_of=datetime.now(UTC), observations=result.observations)
    claims = {o.claim: o for o in report.observations}
    assert claims["filtered_match"].assertion == "PRESENT"
    assert claims["filtered_match"].ref.native_id.endswith(FILTERED + "#/spec/payload/matches/0")
    assert claims["filtered_package"].ref.native_id.endswith(SBOM + "#/spec/syft/artifacts/0")
    assert claims["image_match"].ref.native_id.endswith(IMAGE + "#/spec/payload/matches/0")
    assert report.exploitability == "INCONCLUSIVE" and all(
        o.confidence is None for o in report.observations
    )


def test_distinguish_learning_from_absence() -> None:
    for count, completion, status, rv, learning in [
        (0, "partial", "ready", "12", "PARTIAL"),
        (None, "complete", "ready", "12", "PARTIAL"),
        (0, "complete", "completed", "13", "UNKNOWN"),
        (None, "complete", "", "12", "UNKNOWN"),
    ]:
        docs = objects()
        docs[FILTERED]["spec"]["payload"].update(matches=[], ignoredMatches=[MATCH])
        docs[FILTERED]["metadata"]["annotations"]["kubescape.io/completion"] = completion
        docs[PROFILE]["metadata"]["annotations"].update(
            {"kubescape.io/status": status, "kubescape.io/completion": completion}
        )
        docs[PROFILE]["metadata"]["resourceVersion"] = rv
        high = docs[SUMMARY]["spec"]["severities"]["high"]
        if count is None:
            high.pop("relevant")
        else:
            high["relevant"] = count
        result, _ = replay(docs, request_values())
        assert result.learning == learning and result.severities["high"] == high
        assert [o.assertion for o in result.observations if o.claim == "filtered_match"] == [
            "UNKNOWN"
        ]


def test_limit_completed_coverage() -> None:
    docs = objects()
    docs[FILTERED]["spec"]["payload"]["matches"] = []
    result, _ = replay(docs, request_values())
    claim = next(o for o in result.observations if o.claim == "filtered_match")
    assert claim.assertion == "NOT_OBSERVED" and claim.coverage == "COMPLETE"
    assert (claim.scope.start, claim.scope.end) == (
        datetime.fromisoformat(START),
        datetime.fromisoformat(END),
    )
    assert assess_multi_provider(as_of=datetime.now(UTC), observations=[claim]).freshness == (
        "EXPIRED",
    )
    for change in ({"capture": None}, {"max_records": 0}):
        result, _ = replay(docs, request_values() | change)
        assert not any(o.assertion in ("NOT_OBSERVED", "ABSENT") for o in result.observations)


def test_handle_inaccessible_or_conflicting_references() -> None:
    for problem in (
        "forbidden",
        "mismatch",
        "scope",
        "wrong kind",
        "limit",
        "missing refs",
        "filtered flag",
    ):
        docs, args = objects(), request_values()
        refs = docs[SUMMARY]["spec"]["vulnerabilitiesRef"]
        if problem == "forbidden":
            docs[FILTERED] = 403
        elif problem == "mismatch":
            docs[FILTERED]["metadata"]["labels"]["kubescape.io/workload-container-name"] = "sidecar"
        elif problem == "scope":
            refs["relevant"]["namespace"] = "other"
        elif problem == "wrong kind":
            refs["relevant"]["kind"] = "secrets"
        elif problem == "limit":
            args["max_reads"] = 1
        elif problem == "missing refs":
            refs.clear()
        else:
            docs[FILTERED]["spec"]["metadata"]["withRelevancy"] = False
        result, calls = replay(docs, args)
        assert result.gaps and result.documents
        assert [o.assertion for o in result.observations if o.claim == "filtered_match"] == [
            "UNKNOWN"
        ]
        if problem in ("scope", "wrong kind", "missing refs"):
            assert FILTERED not in calls
        if problem == "limit":
            assert len(calls) == 1


def test_documented_request_with_caller_owned_sdk_client(tmp_path: Path) -> None:
    doc = (ROOT / "docs/architecture/kubescape.md").read_text()
    python, example = (
        re.findall(rf"```{lang}\n(.*?)\n```", doc, re.S)[0] for lang in ("python", "json")
    )
    script = tmp_path / "compare.py"
    script.write_text(python)
    compare = runpy.run_path(str(script))["compare"]
    with ApiClient(CONFIG) as sdk, transport(objects()) as calls:
        original = sdk.rest_client.pool_manager
        report = compare(sdk, example)
        assert sdk.rest_client.pool_manager is original
    assert set(calls) == {SUMMARY, FILTERED, IMAGE, PROFILE, SBOM}
    assert {o.claim: o.assertion for o in report.observations} == {
        "image_match": "PRESENT",
        "filtered_match": "PRESENT",
        "filtered_package": "PRESENT",
    }


@pytest.mark.parametrize(
    "role,status", [(FILTERED, 302), (PROFILE, 403), (SBOM, 404), (IMAGE, 401)]
)
def test_http_errors_preserve_independent_evidence(role: str, status: int) -> None:
    docs = objects()
    docs[role] = status
    result, calls = replay(docs, request_values())
    assert f"{role}: HTTP {status}" in result.gaps and calls.count(role) == 1
    claim = next(o for o in result.observations if o.claim == "filtered_match")
    assert claim.assertion == ("UNKNOWN" if role == FILTERED else "PRESENT")
    if role == PROFILE:
        assert result.learning == "UNKNOWN"


def test_transport_and_record_budgets_are_shared() -> None:
    for field in ("max_reads", "max_bytes", "max_records", "timeout_seconds"):
        result, calls = replay({}, request_values() | {field: 0})
        assert not calls and not result.documents and result.gaps
    docs = objects()
    docs[FILTERED]["spec"]["payload"]["matches"] *= 500
    args = request_values() | {"max_records": 10}
    result, _ = replay(docs, args)
    assert f"{FILTERED}: record limit" in result.gaps and FILTERED not in result.documents
    result, _ = replay(docs, request_values() | {"max_bytes": 1})
    assert not result.documents and any("byte limit" in gap for gap in result.gaps)


def test_time_spent_preparing_auth_consumes_the_deadline() -> None:
    from kimera.container.integrations.kubescape import RelevancyRequest, read_relevancy

    now = [0.0]
    with ApiClient(CONFIG) as sdk, transport({}) as calls:

        def finish_late(_: Configuration) -> None:
            now[0] = 15.0

        with (
            patch.object(sdk.configuration, "refresh_api_key_hook", finish_late),
            patch("kimera.container.integrations.kubescape.reader.monotonic", lambda: now[0]),
        ):
            result = read_relevancy(sdk, RelevancyRequest.model_validate(request_values()))
    assert not calls and not result.documents and result.gaps


@pytest.mark.parametrize(
    "change", ["late profile", "different template", "wrong capture", "late interval"]
)
def test_complete_profile_requires_contemporaneous_revision(change: str) -> None:
    docs, args = objects(), request_values()
    docs[FILTERED]["spec"]["payload"]["matches"] = []
    if change == "late profile":
        docs[PROFILE]["metadata"]["creationTimestamp"] = "2024-01-01T00:00:00Z"
    elif change == "different template":
        docs[PROFILE]["metadata"]["labels"] = {"kubescape.io/instance-template-hash": "def"}
        docs[FILTERED]["metadata"]["labels"]["kubescape.io/instance-template-hash"] = "abc"
    elif change == "wrong capture":
        args["capture"]["manifest_uid"] = "replacement"
    else:
        args["capture"]["end"] = "2024-01-01T00:00:00Z"
    result, _ = replay(docs, args)
    assert result.learning == "UNKNOWN"
    assert (
        next(o for o in result.observations if o.claim == "filtered_match").assertion == "UNKNOWN"
    )


def test_invalid_or_shared_manifest_references_do_not_trigger_gets() -> None:
    for bad_name in (".", "..", "../../secrets/a", "%2e%2e", "x/y", "q?watch=true", ""):
        docs = objects()
        docs[SUMMARY]["spec"]["vulnerabilitiesRef"]["relevant"]["name"] = bad_name
        result, calls = replay(docs, request_values())
        assert result.gaps and set(calls) == {SUMMARY, ROLLUP, IMAGE, PROFILE}
    docs = objects()
    refs = docs[SUMMARY]["spec"]["vulnerabilitiesRef"]
    refs["relevant"] = refs["all"]
    result, calls = replay(docs, request_values())
    assert result.gaps and set(calls) == {SUMMARY, ROLLUP, PROFILE}


@pytest.mark.parametrize("resource", [PROFILE, SBOM, FILTERED])
def test_identity_conflicts_do_not_supply_claims(resource: str) -> None:
    args, docs = request_values(), objects()
    docs[resource]["metadata"]["annotations"]["kubescape.io/instance-id"] = INSTANCE.replace(
        "abc", "new"
    )
    result, _ = replay(docs, args)
    assert result.gaps and resource in result.documents
    if resource == SBOM:
        assert all(o.claim != "filtered_package" for o in result.observations)
    elif resource == PROFILE:
        assert result.learning == "UNKNOWN"
    else:
        assert (
            next(o for o in result.observations if o.claim == "filtered_match").assertion
            == "UNKNOWN"
        )


def test_ambiguous_or_malformed_matches_cannot_establish_absence() -> None:
    for row in (
        None,
        {},
        {"vulnerability": {"id": ""}},
        MATCH | {"artifact": {}},
        MATCH | {"artifact": MATCH["artifact"] | {"version": "different"}},
    ):
        docs = objects()
        docs[FILTERED]["spec"]["payload"]["matches"] = [row]
        result, _ = replay(docs, request_values())
        assert result.gaps
        assert (
            next(o for o in result.observations if o.claim == "filtered_match").assertion
            == "UNKNOWN"
        )
