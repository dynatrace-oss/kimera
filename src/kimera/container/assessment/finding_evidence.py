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

from collections.abc import Iterable, Mapping
from datetime import datetime
from decimal import Decimal
from typing import Literal

from pydantic import AwareDatetime, BaseModel, Field

from kimera.container.assessment.exposure import ExposureContext
from kimera.container.integrations import epss as epss_adapter
from kimera.container.integrations import kev as kev_adapter
from kimera.container.integrations.digest_join import _UnmatchedReason, join_workload_findings
from kimera.container.integrations.epss import EpssReport, EpssSnapshot
from kimera.container.integrations.kev import KevReport, KevRow
from kimera.container.integrations.trivy_importer import ImportedReport
from kimera.domain.workload_identity import WorkloadIdentity


class ExposureEvidence(BaseModel, frozen=True, extra="forbid"):
    """Declarations collected separately from the keyed inventory observation."""

    declarations: ExposureContext
    observed_at: AwareDatetime
    source_ref: str = Field(pattern=r"\S")


class ContainerMatch(BaseModel, frozen=True):
    """One digest match and its supplied declaration record, if any."""

    identity: WorkloadIdentity
    exposure: ExposureEvidence | None


class KevSnapshot(BaseModel, frozen=True):
    """Catalog metadata shared by the membership rows."""

    catalog_version: str
    date_released: str
    retrieved_at: AwareDatetime
    source_url: str
    catalog_sha256: str
    schema_revision: str


class FindingEvidence(BaseModel, frozen=True):
    """Image evidence, scoped inventory matches and advisory-level context."""

    source_pointer: str
    vulnerability_id: str
    package: str
    installed_version: str
    registry_digest: str | None
    image_presence: Literal["PRESENT"] = "PRESENT"
    workload_exploitability: Literal["INCONCLUSIVE"] = "INCONCLUSIVE"
    matches: tuple[ContainerMatch, ...]
    unmatched_reason: _UnmatchedReason | None
    inventory_observed_at: AwareDatetime | None
    kev: KevRow
    epss_score: Decimal | None
    epss_percentile: Decimal | None
    explanation: str


class FindingEvidenceReport(BaseModel, frozen=True):
    """Scan, inventory and snapshot provenance, including when there are no rows."""

    report_sha256: str
    producer_sha256: str
    producer_version: str
    db_version: int
    db_updated_at: str
    schema_version: int
    cluster: str | None
    artifact_name: str | None
    as_of: AwareDatetime
    kev_snapshot: KevSnapshot
    epss_snapshot: EpssSnapshot | None
    findings: tuple[FindingEvidence, ...]


def _check_alignment(report: ImportedReport, enrichment: KevReport | EpssReport) -> None:
    if (enrichment.report_sha256, enrichment.producer_sha256) != (
        report.report_sha256,
        report.producer_sha256,
    ):
        raise ValueError("enrichment input hashes differ from the scan")
    if len(enrichment.rows) != len(report.findings):
        raise ValueError("enrichment row count differs from the scan")
    syntax = kev_adapter._CVE if isinstance(enrichment, KevReport) else epss_adapter._CVE
    for i, finding in enumerate(report.findings):
        row = enrichment.rows[i]
        advisory = finding.vulnerability_id
        expected = advisory if syntax.fullmatch(advisory) else None
        if (row.source_pointer, row.cve_id) != (finding.source_pointer, expected):
            raise ValueError(f"enrichment pointer or CVE differs at {finding.source_pointer}")


def assess_findings(
    report: ImportedReport,
    observations: Iterable[WorkloadIdentity],
    kev: KevReport,
    *,
    as_of: datetime,
    exposures: Mapping[WorkloadIdentity, ExposureEvidence] | None = None,
    epss: EpssReport | None = None,
) -> FindingEvidenceReport:
    """Explain supplied findings without reading workloads or fetching advisory data."""
    if not isinstance(kev, KevReport) or (epss is not None and not isinstance(epss, EpssReport)):
        raise TypeError("expected a KevReport and an optional EpssReport")
    _check_alignment(report, kev)
    if epss is not None:
        _check_alignment(report, epss)
    joined = join_workload_findings(report, observations, as_of=as_of)
    rows = []
    for i, (finding, attribution, membership) in enumerate(
        zip(report.findings, joined.findings, kev.rows, strict=True)
    ):
        matches = tuple(
            ContainerMatch(
                identity=obs, exposure=exposures.get(obs) if exposures is not None else None
            )
            for obs in attribution.matches
        )
        if matches:
            supplied = sum(match.exposure is not None for match in matches)
            inventory = (
                f"Digest matches: {len(matches)}. Matches with declaration records: {supplied}."
            )
        elif attribution.unmatched_reason == "missing_registry_digest":
            inventory = "No match: the scan has no registry digest."
        else:
            inventory = "No match: no eligible observation had the scan digest at the cutoff."
        scores = epss.rows[i] if epss is not None else None
        score = scores.score if scores is not None else None
        rows.append(
            FindingEvidence(
                source_pointer=finding.source_pointer,
                vulnerability_id=finding.vulnerability_id,
                package=finding.package,
                installed_version=finding.installed_version,
                registry_digest=finding.registry_digest,
                matches=matches,
                unmatched_reason=attribution.unmatched_reason,
                inventory_observed_at=attribution.inventory_observed_at,
                kev=membership,
                epss_score=score,
                epss_percentile=scores.percentile if scores is not None else None,
                explanation=(
                    f"Trivy reported {finding.vulnerability_id} for {finding.package} "
                    f"{finding.installed_version} in the image. {inventory} "
                    f"KEV: {membership.membership}. EPSS: {score if score is not None else 'unavailable'}. "
                    "These records do not establish workload exploitability."
                ),
            )
        )
    return FindingEvidenceReport(
        **joined.model_dump(exclude={"findings"}),
        kev_snapshot=KevSnapshot.model_validate(kev, from_attributes=True),
        epss_snapshot=epss.snapshot if epss is not None else None,
        findings=tuple(rows),
    )
