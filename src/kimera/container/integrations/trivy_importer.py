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
import re
from collections.abc import Iterator, Sequence
from datetime import datetime
from typing import Annotated, Literal, Never

from pydantic import BaseModel, ConfigDict, Field

from kimera.domain.workload_identity import WorkloadIdentity, registry_reference_digest

_Text = Annotated[str, Field(pattern=r"\S")]
_Version = Literal["0.70.0"]
_Schema2 = Annotated[int, Field(ge=2, le=2)]
_Severity = Literal["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
_PACKAGE_CLASSES = ("os-pkgs", "lang-pkgs")
_COMPONENT_KINDS = ("Cluster", "NodeComponents", "ControlPlaneComponents")


class PackageFinding(BaseModel, frozen=True):
    """One advisory at a JSON pointer in the original report."""

    vulnerability_id: str
    package: str
    installed_version: str
    fixed_version: str | None
    severity: _Severity
    target: str
    result_class: str
    result_type: str
    source_pointer: str
    registry_digest: str | None
    image_reference: str | None
    image_id: str | None = Field(description="Image configuration ID, never a match key")
    namespace: str | None
    resource_kind: str | None
    resource_name: str | None
    workload: WorkloadIdentity | None


class ImportedReport(BaseModel, frozen=True):
    """Package findings and provenance shared by every row, including empty imports."""

    schema_version: int
    cluster: str | None
    artifact_name: str | None
    producer_version: str
    db_version: int
    db_updated_at: str = Field(description="Exact VulnerabilityDB.UpdatedAt, including nanoseconds")
    report_sha256: str
    producer_sha256: str
    findings: tuple[PackageFinding, ...]


def _instant(value: str) -> tuple[datetime, int]:
    match = re.fullmatch(
        r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.(\d{1,9}))?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)",
        value,
        re.ASCII,
    )
    if not match:
        raise ValueError("expected an RFC 3339 timestamp")
    second = datetime.fromisoformat(value).replace(microsecond=0)
    if second.year == 1:
        raise ValueError("expected a populated scan timestamp")
    return second, int((match[1] or "").ljust(9, "0"))


class _Wire(BaseModel):
    model_config = ConfigDict(strict=True)


class _Database(_Wire):
    Version: _Schema2
    UpdatedAt: str


class _Standalone(_Wire, extra="forbid"):
    Version: _Version


class _Producer(_Standalone):
    VulnerabilityDB: _Database
    JavaDB: dict[str, object] = {}
    CheckBundle: dict[str, object] = {}


class _Vulnerability(_Wire):
    VulnerabilityID: _Text
    PkgName: _Text
    InstalledVersion: _Text
    FixedVersion: _Text | Literal[""] = ""
    Severity: _Severity


class _Result(_Wire, extra="forbid"):
    Target: str
    Class: Literal[
        "os-pkgs",
        "lang-pkgs",
        "config",
        "secret",
        "license",
        "license-file",
        "custom",
        "unknown",
        "",
    ] = ""
    Type: str = ""
    Vulnerabilities: list[_Vulnerability] = []
    Packages: list[dict[str, object]] = []
    MisconfSummary: dict[str, int] = {}
    Misconfigurations: list[dict[str, object]] = []
    Secrets: list[dict[str, object]] = []
    Licenses: list[dict[str, object]] = []
    CustomResources: list[dict[str, object]] = []
    ExperimentalModifiedFindings: list[dict[str, object]] = []


class _Metadata(_Wire):
    RepoDigests: list[_Text] = []
    Reference: str = ""
    ImageID: _Text = ""

    def digest(self, artifact_name: str) -> str | None:
        pins = [*self.RepoDigests, *([self.Reference] if "@" in self.Reference else [])]
        # ArtifactName can also be the path to an image archive.
        if not artifact_name.startswith(("/", "./", "../")) and re.search(
            r"@[\w.+-]+:[^/]*$", artifact_name
        ):
            pins.append(artifact_name)
        digests = {registry_reference_digest(ref) for ref in pins}
        if None in digests or len(digests) > 1:
            raise ValueError("invalid or conflicting registry digest references")
        return next(iter(digests), None)


class _Image(_Wire, extra="forbid"):
    SchemaVersion: _Schema2
    ArtifactType: Literal["container_image"]
    ArtifactName: _Text
    ArtifactID: _Text = ""
    Trivy: _Standalone
    ReportID: _Text = ""
    CreatedAt: _Text = ""
    Metadata: _Metadata = Field(default_factory=_Metadata)
    Results: list[_Result] = []


class _Resource(_Wire, extra="forbid"):
    Namespace: _Text = ""
    Kind: _Text
    Name: _Text
    Metadata: Annotated[list[_Metadata], Field(min_length=1, max_length=1)]
    Results: list[_Result] = []
    Error: Literal[""] = ""

    def matches(self, observation: WorkloadIdentity, cluster: str) -> bool:
        if (observation.cluster, observation.namespace) != (cluster, self.Namespace):
            return False
        if self.Kind == "Pod":
            return self.Name == observation.pod_name
        return (self.Kind, self.Name) == (observation.workload_kind, observation.workload_name)


class _Kubernetes(_Wire, extra="forbid"):
    SchemaVersion: Annotated[int, Field(ge=0, le=0)] = 0
    ClusterName: _Text
    Resources: list[_Resource]


def _object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    members = dict(pairs)
    if len(members) != len(pairs):
        raise ValueError("duplicate JSON object member")
    return members


def _invalid_constant(value: str) -> Never:
    raise ValueError(f"invalid JSON number: {value}")


def _decode(raw: str | bytes) -> tuple[dict[str, object], str]:
    content = raw.encode("utf-8") if isinstance(raw, str) else raw
    doc = json.loads(content, object_pairs_hook=_object, parse_constant=_invalid_constant)
    if not isinstance(doc, dict):
        raise ValueError("expected a Trivy JSON object")
    return doc, hashlib.sha256(content).hexdigest()


def _findings(
    results: Sequence[_Result],
    metadata: _Metadata,
    observations: dict[str, list[WorkloadIdentity]],
    *,
    artifact_name: str = "",
    cluster: str = "",
    resource: _Resource | None = None,
    pointer: str = "",
) -> Iterator[PackageFinding]:
    digest = metadata.digest(artifact_name)
    matches = [
        obs
        for obs in observations.get(digest or "", ())
        if resource is None or resource.matches(obs, cluster)
    ]
    for i, result in enumerate(results):
        if result.Class not in _PACKAGE_CLASSES:
            if result.Vulnerabilities:
                raise ValueError("vulnerabilities require an os-pkgs or lang-pkgs result")
            continue
        if not result.Target.strip() or not result.Type.strip():
            raise ValueError("package result missing Target or Type")
        if resource and resource.Kind in _COMPONENT_KINDS:
            if digest or metadata.ImageID:
                raise ValueError("cluster component carries image identity")
            continue
        if resource and not resource.Namespace:
            raise ValueError("image package resource missing Namespace")
        for j, vuln in enumerate(result.Vulnerabilities):
            yield PackageFinding(
                vulnerability_id=vuln.VulnerabilityID,
                package=vuln.PkgName,
                installed_version=vuln.InstalledVersion,
                fixed_version=vuln.FixedVersion or None,
                severity=vuln.Severity,
                target=result.Target,
                result_class=result.Class,
                result_type=result.Type,
                source_pointer=f"{pointer}/Results/{i}/Vulnerabilities/{j}",
                registry_digest=digest,
                image_reference=metadata.Reference or None,
                image_id=metadata.ImageID or None,
                namespace=resource.Namespace if resource else None,
                resource_kind=resource.Kind if resource else None,
                resource_name=resource.Name if resource else None,
                workload=matches[0] if len(matches) == 1 else None,
            )


def import_trivy_report(
    report_json: str | bytes,
    producer_json: str | bytes,
    observations: Sequence[WorkloadIdentity] = (),
) -> ImportedReport:
    """Import paired standalone report and version JSON or raise ValueError without partial rows."""
    doc, report_hash = _decode(report_json)
    version, producer_hash = _decode(producer_json)
    producer = _Producer.model_validate(version)
    updated_at = _instant(producer.VulnerabilityDB.UpdatedAt)
    by_digest: dict[str, list[WorkloadIdentity]] = {}
    for observation in observations:
        if digest := observation.registry_digest:
            by_digest.setdefault(digest, []).append(observation)
    if "Resources" in doc:
        k8s = _Kubernetes.model_validate(doc)
        schema, cluster, name = k8s.SchemaVersion, k8s.ClusterName, None
        findings = tuple(
            finding
            for i, resource in enumerate(k8s.Resources)
            for finding in _findings(
                resource.Results,
                resource.Metadata[0],
                by_digest,
                cluster=cluster,
                resource=resource,
                pointer=f"/Resources/{i}",
            )
        )
    else:
        image = _Image.model_validate(doc)
        if image.CreatedAt and _instant(image.CreatedAt) < updated_at:
            raise ValueError("report CreatedAt precedes VulnerabilityDB.UpdatedAt")
        schema, cluster, name = image.SchemaVersion, None, image.ArtifactName
        findings = tuple(_findings(image.Results, image.Metadata, by_digest, artifact_name=name))
    return ImportedReport(
        schema_version=schema,
        cluster=cluster,
        artifact_name=name,
        producer_version=producer.Version,
        db_version=producer.VulnerabilityDB.Version,
        db_updated_at=producer.VulnerabilityDB.UpdatedAt,
        report_sha256=report_hash,
        producer_sha256=producer_hash,
        findings=findings,
    )
