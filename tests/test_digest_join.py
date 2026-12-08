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
from datetime import UTC, timedelta
from pathlib import Path

import pytest

from kimera.container.integrations.trivy_importer import import_trivy_report
from kimera.domain.workload_identity import WorkloadIdentity

FIXTURES = Path(__file__).parent / "fixtures"
TRIVY = FIXTURES / "trivy"
IMAGE = (TRIVY / "image.json").read_bytes()
K8S = (TRIVY / "kubernetes.json").read_bytes()
VERSION = (TRIVY / "version.json").read_bytes()
IDENTITIES = json.loads((FIXTURES / "workload_identity.json").read_bytes())


def _observe(name: str, **fields: object) -> WorkloadIdentity:
    return WorkloadIdentity.model_validate(
        IDENTITIES["base"] | IDENTITIES["observations"][name]["fields"] | fields
    )


def test_resolve_tag_drift_at_the_cutoff() -> None:
    from kimera.container.integrations.digest_join import join_workload_findings

    before, after = _observe("ledger"), _observe("later")
    report = import_trivy_report(IMAGE, VERSION, [before])
    assert report.findings[0].workload == before
    history = [after, before, before]
    for cutoff, expected in (
        (before.observed_at - timedelta(microseconds=1), ()),
        (before.observed_at, (before,)),
        (after.observed_at - timedelta(microseconds=1), (before,)),
        (after.observed_at, ()),
    ):
        result = join_workload_findings(report, history, as_of=cutoff)
        assert result == join_workload_findings(report, reversed(history), as_of=cutoff)
        (row,) = result.findings
        assert row.matches == expected
        assert row.unmatched_reason == (None if expected else "no_eligible_match")
        assert result.as_of == cutoff

    for image_id in (None, before.registry_digest, before.declared_image):
        unknown = _observe("later", image_id=image_id, declared_image=IDENTITIES["pinned_image"])
        result = join_workload_findings(report, [before, unknown], as_of=unknown.observed_at)
        assert result.findings[0].matches == ()

    conflicting = _observe("ledger", observed_at=after.observed_at)
    for tied in ([after, conflicting], [conflicting, after]):
        conflict = join_workload_findings(report, [before, *tied], as_of=after.observed_at)
        assert conflict.findings[0].matches == ()
    alternate_offset = _observe("ledger", observed_at=before.observed_at.astimezone(UTC))
    duplicate_times = [alternate_offset, before]
    same = join_workload_findings(report, duplicate_times, as_of=before.observed_at)
    reordered = join_workload_findings(report, reversed(duplicate_times), as_of=before.observed_at)
    assert same.findings[0].matches == (before,)
    assert same.model_dump_json() == reordered.model_dump_json()
    with pytest.raises(ValueError, match="timezone-aware"):
        join_workload_findings(report, [], as_of=before.observed_at.replace(tzinfo=None))


def test_keep_scoped_replicas_distinct() -> None:
    from kimera.container.integrations.digest_join import join_workload_findings

    ledger, sidecar = _observe("ledger"), _observe("sidecar")
    replica = _observe("ledger", pod_name="replica", pod_uid="replica-uid")
    wrong_cluster = _observe("ledger", cluster="east")
    wrong_namespace = _observe("ledger", namespace="orders")
    wrong_kind = _observe("ledger", pod_name="cron", pod_uid="cron-uid", workload_kind="CronJob")
    wrong_owner = _observe("ledger", pod_name="audit", pod_uid="audit-uid", workload_name="audit")
    inventory = [
        replica,
        ledger,
        wrong_cluster,
        ledger,
        sidecar,
        wrong_namespace,
        wrong_kind,
        wrong_owner,
    ]
    cutoff = ledger.observed_at
    k8s = import_trivy_report(K8S, VERSION)
    pod = join_workload_findings(k8s, inventory, as_of=cutoff)
    assert [row.matches for row in pod.findings] == [(ledger,), (sidecar,)]

    document = json.loads(K8S)
    document["Resources"][0].update(Kind=ledger.workload_kind, Name=ledger.workload_name)
    controller = import_trivy_report(json.dumps(document), VERSION)
    joined = join_workload_findings(controller, inventory, as_of=cutoff)
    assert set(joined.findings[0].matches) == {ledger, replica}
    assert len(joined.findings[0].matches) == 2
    assert joined == join_workload_findings(controller, reversed(inventory), as_of=cutoff)
    image = import_trivy_report(IMAGE, VERSION)
    assert set(join_workload_findings(image, inventory, as_of=cutoff).findings[0].matches) == {
        ledger,
        replica,
        wrong_cluster,
        wrong_namespace,
        wrong_kind,
        wrong_owner,
    }

    drifted = _observe("later")
    later = drifted.observed_at
    drift = join_workload_findings(k8s, [*inventory, drifted], as_of=later)
    assert drift.findings[0].matches == ()
    assert set(drift.findings[1].matches) == {drifted, sidecar}

    replacement = _observe("sidecar", pod_uid="replacement", observed_at=later)
    replaced = join_workload_findings(k8s, [*inventory, replacement], as_of=later)
    assert [row.matches for row in replaced.findings] == [(), (replacement,)]
    tied_uid = _observe("ledger", observed_at=later)
    for competing in ([tied_uid, replacement], [replacement, tied_uid]):
        tied = join_workload_findings(k8s, [*inventory, *competing], as_of=later)
        assert [row.matches for row in tied.findings] == [(), ()]

    moved = _observe("ledger", workload_name="audit", workload_uid="audit-owner", observed_at=later)
    changed_owner = join_workload_findings(controller, [ledger, moved, replica], as_of=later)
    assert changed_owner.findings[0].matches == (replica,)


def test_retain_evidence_without_a_match() -> None:
    from kimera.container.integrations.digest_join import join_workload_findings

    ledger, sidecar = _observe("ledger"), _observe("sidecar")
    cutoff = ledger.observed_at - timedelta(days=1)
    document = json.loads(K8S)
    document["Resources"][0]["Metadata"][0].pop("RepoDigests")
    document["Resources"].append(document["Resources"][1])
    source = import_trivy_report(json.dumps(document), VERSION, [sidecar])
    assert source.findings[1].workload == sidecar
    result = join_workload_findings(source, [sidecar], as_of=cutoff)
    assert [row.source_pointer for row in result.findings] == [
        f.source_pointer for f in source.findings
    ]
    assert [row.matches for row in result.findings] == [(), (), ()]
    assert [row.unmatched_reason for row in result.findings] == [
        "missing_registry_digest",
        "no_eligible_match",
        "no_eligible_match",
    ]

    document["Resources"] = []
    empty = import_trivy_report(json.dumps(document), VERSION)
    no_rows = join_workload_findings(empty, [], as_of=cutoff)
    assert no_rows.findings == ()
    for joined, original in ((result, source), (no_rows, empty)):
        assert joined.report_sha256 == original.report_sha256
        assert joined.producer_sha256 == original.producer_sha256
        assert joined.db_updated_at == "2026-11-12T07:01:33.828310435Z"
        assert joined.as_of == cutoff


def test_report_inventory_freshness_without_attribution() -> None:
    from kimera.container.integrations.digest_join import join_workload_findings

    ledger, later = _observe("ledger"), _observe("later")
    document = json.loads(K8S)
    document["Resources"][0].update(Kind=ledger.workload_kind, Name=ledger.workload_name)
    controller_and_pod = import_trivy_report(json.dumps(document), VERSION)
    replacement = _observe("later", workload_name="audit", pod_uid="new")
    conflicting = _observe("later", workload_name="audit", pod_uid="new", image_id=None)
    cutoff = later.observed_at + timedelta(minutes=10)
    elsewhere = [
        _observe("later", cluster="east", observed_at=cutoff, image_id=None),
        _observe("later", namespace="orders", observed_at=cutoff, image_id=None),
    ]
    future = _observe("ledger", observed_at=cutoff + timedelta(seconds=1))
    inventory = [ledger, replacement, conflicting, *elsewhere, future]
    for history in (iter(inventory), reversed(inventory)):
        joined = join_workload_findings(controller_and_pod, history, as_of=cutoff)
        owner, pod = joined.findings
        assert owner.matches == pod.matches == ()
        assert owner.inventory_observed_at == ledger.observed_at
        assert pod.inventory_observed_at == later.observed_at
        assert owner.inventory_observed_at.utcoffset() == timedelta(0)

    for empty_scope in ([], [future, *elsewhere]):
        joined = join_workload_findings(controller_and_pod, iter(empty_scope), as_of=cutoff)
        assert [row.inventory_observed_at for row in joined.findings] == [None, None]

    image = import_trivy_report(IMAGE, VERSION)
    (row,) = join_workload_findings(image, iter(inventory), as_of=cutoff).findings
    assert row.inventory_observed_at == cutoff and row.matches == ()
    alternate = _observe("ledger", observed_at=ledger.observed_at.astimezone(UTC))
    for equivalent in (ledger, alternate):
        (row,) = join_workload_findings(image, iter([equivalent]), as_of=cutoff).findings
        assert row.matches == (ledger,)
        assert row.inventory_observed_at == ledger.observed_at
        assert row.inventory_observed_at.utcoffset() == timedelta(0)

    missing = json.loads(IMAGE)
    missing["Metadata"].pop("RepoDigests")
    source = import_trivy_report(json.dumps(missing), VERSION)
    (row,) = join_workload_findings(source, iter([ledger]), as_of=cutoff).findings
    assert row.unmatched_reason == "missing_registry_digest"
    assert row.inventory_observed_at == ledger.observed_at
