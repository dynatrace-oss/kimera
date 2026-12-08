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
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from kimera.domain.workload_identity import WorkloadIdentity

if TYPE_CHECKING:
    from kimera.container.integrations.trivy_importer import ImportedReport

FIXTURES = Path(__file__).parent / "fixtures"
TRIVY = FIXTURES / "trivy"
IMAGE = (TRIVY / "image.json").read_bytes()
K8S = (TRIVY / "kubernetes.json").read_bytes()
VERSION = (TRIVY / "version.json").read_bytes()
JOURNAL_REFERENCE = json.loads(K8S)["Resources"][1]["Metadata"][0]["Reference"]
OMIT = object()


def _import(
    report: bytes | str, producer: bytes | str = VERSION, *observations: WorkloadIdentity
) -> "ImportedReport":
    from kimera.container.integrations.trivy_importer import import_trivy_report

    return import_trivy_report(report, producer, observations)


def _observe(name: str, **changes: str) -> WorkloadIdentity:
    known = json.loads((FIXTURES / "workload_identity.json").read_bytes())
    return WorkloadIdentity.model_validate(
        known["base"] | known["observations"][name]["fields"] | changes
    )


def _change(raw: bytes, path: str, value: object) -> str:
    # Mutations may address any member of the native, heterogeneous JSON document.
    document = json.loads(raw)
    parent: Any = document
    *keys, last = path.split("/")
    for key in keys:
        parent = parent[int(key) if isinstance(parent, list) else key]
    if value is OMIT:
        del parent[last]
    else:
        parent[last] = value
    return json.dumps(document)


def test_import_a_pinned_image_report() -> None:
    observed = _observe("ledger")
    report = _import(IMAGE, VERSION, observed)
    assert (report.schema_version, report.artifact_name) == (2, observed.declared_image)
    assert (report.producer_version, report.db_version, report.db_updated_at) == (
        "0.70.0",
        2,
        "2026-11-12T07:01:33.828310435Z",
    )
    assert report.report_sha256 == hashlib.sha256(IMAGE).hexdigest()
    assert report.producer_sha256 == hashlib.sha256(VERSION).hexdigest()
    (finding,) = report.findings
    assert (finding.target, finding.result_class, finding.result_type) == (
        observed.declared_image + " (alpine 3.20.1)",
        "os-pkgs",
        "alpine",
    )
    assert (
        finding.vulnerability_id,
        finding.package,
        finding.installed_version,
        finding.fixed_version,
        finding.severity,
    ) == ("EXAMPLE-001", "example-ledger", "1.0-r0", "1.0-r2", "HIGH")
    assert finding.registry_digest == observed.registry_digest
    assert finding.image_reference == observed.declared_image
    assert finding.image_id == json.loads(IMAGE)["Metadata"]["ImageID"]
    assert finding.workload == observed
    assert finding.source_pointer == "/Results/0/Vulnerabilities/0"


@pytest.mark.parametrize("reverse", [True, False])
def test_match_a_detailed_resource_by_digest(reverse: bool) -> None:
    document = json.loads(K8S)
    if reverse:
        document["Resources"].reverse()
    ledger, journal = _observe("ledger"), _observe("sidecar")
    others = [_observe("ledger", **{key: "other"}) for key in ("cluster", "namespace", "pod_name")]
    report = _import(json.dumps(document), VERSION, journal, *others, ledger)
    assert (report.schema_version, report.cluster) == (0, ledger.cluster)
    assert len(report.findings) == 2
    by_id = {f.vulnerability_id: f for f in report.findings}
    for advisory, obs, target in [
        ("EXAMPLE-001", ledger, ledger.declared_image + " (alpine 3.20.1)"),
        ("EXAMPLE-002", journal, "opt/journal/go.mod"),
    ]:
        finding = by_id[advisory]
        assert (finding.workload, finding.registry_digest, finding.target) == (
            obs,
            obs.registry_digest,
            target,
        )
        assert (finding.namespace, finding.resource_kind, finding.resource_name) == (
            obs.namespace,
            "Pod",
            obs.pod_name,
        )
        index = int(finding.source_pointer.split("/")[2])
        assert (
            document["Resources"][index]["Results"][0]["Vulnerabilities"][0]["VulnerabilityID"]
            == advisory
        )
    assert by_id["EXAMPLE-002"].fixed_version is None


def test_import_without_client_network_or_subprocess(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("offline import attempted external I/O")

    monkeypatch.setitem(sys.modules, "kubernetes", None)
    for path in (
        "socket.socket.connect",
        "socket.socket.connect_ex",
        "socket.getaddrinfo",
        "subprocess.Popen",
        "os.system",
    ):
        monkeypatch.setattr(path, forbidden)
    assert _import(IMAGE).findings[0].vulnerability_id == "EXAMPLE-001"
    assert _import(K8S).findings[1].vulnerability_id == "EXAMPLE-002"


def test_controller_requires_kind_name_and_unique_observation() -> None:
    document = json.loads(K8S)
    document["Resources"][0].update(Kind="Deployment", Name="ledger")
    ledger = _observe("ledger")
    others = [_observe("ledger", **{key: "other"}) for key in ("workload_kind", "workload_name")]
    encoded = json.dumps(document)
    assert _import(encoded, VERSION, *others, ledger).findings[0].workload == ledger
    for observations in [others, [ledger, _observe("ledger", pod_uid="replacement")]]:
        finding = _import(encoded, VERSION, *observations).findings[0]
        assert finding.workload is None
        assert finding.registry_digest == ledger.registry_digest


@pytest.mark.parametrize("source", ["ArtifactName", "Reference", "RepoDigests"])
def test_each_pullable_digest_source_is_sufficient(source: str) -> None:
    document = json.loads(IMAGE)
    metadata = document["Metadata"]
    pinned = metadata.pop("RepoDigests")[0]
    if source == "ArtifactName":
        document[source] = pinned
    else:
        metadata[source] = [pinned] if source == "RepoDigests" else pinned
    observed = _observe("ledger")
    finding = _import(json.dumps(document), VERSION, observed).findings[0]
    assert finding.workload == observed
    assert finding.registry_digest == observed.registry_digest


def test_tags_config_and_result_targets_are_not_registry_digests() -> None:
    document = json.loads(IMAGE)
    metadata = document["Metadata"]
    pinned = metadata.pop("RepoDigests")[0]
    metadata["ImageID"] = pinned.split("@")[1]
    document["Results"][0]["Target"] = pinned
    observed = _observe("ledger")
    finding = _import(json.dumps(document), VERSION, observed).findings[0]
    assert finding.registry_digest is None and finding.workload is None
    for image_id in (pinned.split("@")[1], observed.declared_image):
        tagged = _observe("ledger", image_id=image_id, declared_image=pinned)
        assert _import(IMAGE, VERSION, tagged).findings[0].workload is None


def test_image_with_zero_metadata_can_omit_it() -> None:
    document = json.loads(IMAGE)
    pinned = document.pop("Metadata")["RepoDigests"][0]
    observed = _observe("ledger")
    assert _import(json.dumps(document), VERSION, observed).findings[0].workload is None
    document["ArtifactName"] = pinned
    finding = _import(json.dumps(document), VERSION, observed).findings[0]
    assert finding.workload == observed and finding.image_id is None


def test_archive_artifact_name_may_contain_at_signs() -> None:
    report = _import(_change(IMAGE, "ArtifactName", "testdata/images/alpine@3.10.tar.gz"))
    assert report.findings[0].registry_digest == _observe("ledger").registry_digest


def test_empty_fix_uses_absent_value_and_preserves_image_level_evidence() -> None:
    report = _import(_change(IMAGE, "Results/0/Vulnerabilities/0/FixedVersion", ""))
    (finding,) = report.findings
    assert finding.fixed_version is None and finding.workload is None
    assert finding.registry_digest == _observe("ledger").registry_digest


def test_image_scan_time_must_not_precede_db_even_with_nanoseconds() -> None:
    for nanos, accepted in [(434, False), (435, True)]:
        report = _change(IMAGE, "CreatedAt", f"2026-11-12T08:01:33.828310{nanos}+01:00")
        if accepted:
            assert _import(report).db_updated_at == "2026-11-12T07:01:33.828310435Z"
        else:
            with pytest.raises(ValueError):
                _import(report)


@pytest.mark.parametrize(
    ("raw", "path", "value"),
    [
        (IMAGE, "Results", OMIT),
        (IMAGE, "Results", []),
        (IMAGE, "Results/0/Vulnerabilities", OMIT),
        (IMAGE, "Results/0/Vulnerabilities", []),
        (K8S, "Resources", []),
        (
            K8S,
            "Resources",
            [{"Namespace": "payments", "Kind": "Pod", "Name": "empty", "Metadata": [{}]}],
        ),
    ],
)
def test_empty_package_evidence(raw: bytes, path: str, value: object) -> None:
    report = _import(_change(raw, path, value))
    assert report.findings == ()
    assert report.db_updated_at == json.loads(VERSION)["VulnerabilityDB"]["UpdatedAt"]


@pytest.mark.parametrize(
    ("raw", "path", "value"),
    [
        (IMAGE, "ArtifactType", "filesystem"),
        (IMAGE, "SchemaVersion", 1),
        (IMAGE, "SchemaVersion", "2"),
        (IMAGE, "Trivy/Version", "dev"),
        (IMAGE, "Trivy", OMIT),
        (IMAGE, "Trivy/Server", {"Version": "0.70.0"}),
        (IMAGE, "Resources", []),
        (IMAGE, "Results", {}),
        (IMAGE, "Results/0/Findings", []),
        (IMAGE, "Results/0/Secrets", {}),
        (IMAGE, "Results/0/Target", " "),
        (IMAGE, "Results/0/Class", "secret"),
        (IMAGE, "Results/0/Vulnerabilities", None),
        (IMAGE, "Results/0/Vulnerabilities/0/VulnerabilityID", OMIT),
        (IMAGE, "Results/0/Vulnerabilities/0/InstalledVersion", 1),
        (IMAGE, "Results/0/Vulnerabilities/0/Severity", "urgent"),
        (IMAGE, "Metadata/RepoDigests", [_observe("ledger").declared_image]),
        (IMAGE, "Metadata/Reference", "image@sha256:nope"),
        (IMAGE, "Metadata/Reference", JOURNAL_REFERENCE),
        (IMAGE, "ArtifactName", "other@" + str(_observe("sidecar").registry_digest)),
        (
            IMAGE,
            "Metadata/RepoDigests",
            ["image@" + str(_observe(n).registry_digest) for n in ("ledger", "sidecar")],
        ),
        (K8S, "Findings", []),
        (K8S, "Resources", OMIT),
        (K8S, "SchemaVersion", 2),
        (K8S, "Resources/1/Namespace", OMIT),
        (K8S, "Resources/1/Metadata", [{}, {}]),
        (K8S, "Resources/1/Results/0/Vulnerabilities/0/PkgName", OMIT),
        (K8S, "Resources/2/Error", "permission denied"),
        pytest.param(K8S, "Resources/1/Error", "image unavailable", id="failed-second-image"),
    ],
)
def test_reject_invalid_reports_atomically(raw: bytes, path: str, value: object) -> None:
    with pytest.raises(ValueError):
        _import(_change(raw, path, value))


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("Version", "0.70.1"),
        ("VulnerabilityDB", OMIT),
        ("VulnerabilityDB/Version", True),
        ("VulnerabilityDB/Version", 3),
        ("VulnerabilityDB/UpdatedAt", OMIT),
        ("VulnerabilityDB/UpdatedAt", "2026-11-12T07:01:33"),
        ("VulnerabilityDB/UpdatedAt", "0001-01-01T00:00:00Z"),
        ("VulnerabilityDB/UpdatedAt", "2026-02-31T12:00:00Z"),
    ],
)
def test_require_matching_standalone_db_provenance(path: str, value: object) -> None:
    with pytest.raises(ValueError):
        _import(K8S, _change(VERSION, path, value))


@pytest.mark.parametrize(
    "raw",
    [
        b"[",
        b"[]",
        b'{"Findings":[],"ClusterName":"x"}',
        IMAGE.replace(b'"SchemaVersion": 2', b'"SchemaVersion": 3, "SchemaVersion": 2'),
    ],
)
def test_unrecognized_or_ambiguous_documents(raw: bytes) -> None:
    with pytest.raises(ValueError):
        _import(raw)
