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
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest

from kimera.container.assessment.exposure import ExposureContext
from kimera.container.integrations.epss import EpssReport, enrich_epss
from kimera.container.integrations.kev import KevReport, enrich_kev
from kimera.container.integrations.trivy_importer import ImportedReport, import_trivy_report
from kimera.domain.workload_identity import WorkloadIdentity

FIXTURES = Path(__file__).parent / "fixtures"
IMAGE = (FIXTURES / "trivy/image.json").read_bytes()
VERSION = (FIXTURES / "trivy/version.json").read_bytes()
CATALOG = (FIXTURES / "kev/catalog.json").read_bytes()
CVE = json.loads(CATALOG)["vulnerabilities"][0]["cveID"]
OBSERVATIONS = json.loads((FIXTURES / "workload_identity.json").read_bytes())
CUTOFF = datetime.fromisoformat("2026-11-12T10:01:02.345678+01:00")
CATALOG_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
SCORE_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
HEADER = b"#model_version:v4,score_date:2026-11-13T04:05:06.123456789Z\ncve,epss,percentile\n"


def _report(*advisories: str, observations: tuple[WorkloadIdentity, ...] = ()) -> ImportedReport:
    image = json.loads(IMAGE)
    result = image["Results"][0]
    original = result["Vulnerabilities"][0]
    result["Vulnerabilities"] = [
        original
        | {"VulnerabilityID": advisory, "PkgName": f"lib-{i}", "InstalledVersion": f"{i}.0"}
        for i, advisory in enumerate(advisories)
    ]
    return import_trivy_report(json.dumps(image), VERSION, observations)


def _kev(report: ImportedReport) -> KevReport:
    return enrich_kev(report, CATALOG, source_url=CATALOG_URL, retrieved_at=CUTOFF)


def _epss(report: ImportedReport, csv_row: str) -> EpssReport:
    return enrich_epss(report, HEADER + csv_row.encode(), source_url=SCORE_URL, retrieved_at=CUTOFF)


def _ledger(**fields: object) -> WorkloadIdentity:
    return WorkloadIdentity.model_validate(
        OBSERVATIONS["base"] | OBSERVATIONS["observations"]["ledger"]["fields"] | fields
    )


def test_preserve_image_findings_without_workload_matches() -> None:
    from kimera.container.assessment.finding_evidence import assess_findings

    old = _ledger()
    report = _report(CVE, CVE, observations=(old,))
    assert all(f.workload == old for f in report.findings)
    replacement = _ledger(pod_uid="replacement", image_id=None, observed_at=CUTOFF)
    result = assess_findings(report, [old, replacement], _kev(report), as_of=CUTOFF)
    assert len(result.findings) == 2
    assert old.pod_uid not in result.model_dump_json()
    for i, row in enumerate(result.findings):
        assert (row.package, row.installed_version, row.vulnerability_id) == (
            f"lib-{i}",
            f"{i}.0",
            CVE,
        )
        assert row.source_pointer == f"/Results/0/Vulnerabilities/{i}"
        assert row.image_presence == "PRESENT" and row.workload_exploitability == "INCONCLUSIVE"
        assert (row.matches, row.unmatched_reason) == ((), "no_eligible_match")
        assert row.inventory_observed_at == CUTOFF
        assert all(value in row.explanation for value in (row.package, row.installed_version, CVE))
        assert "no match" in row.explanation.lower() and "exploitability" in row.explanation.lower()


def test_keep_declarations_with_their_container_observation() -> None:
    from kimera.container.assessment.finding_evidence import ExposureEvidence, assess_findings

    ledger = _ledger()
    sibling = _ledger(container_name="worker")
    current = _ledger(container_name="worker", observed_at=CUTOFF)
    context = ExposureContext.model_validate(
        dict.fromkeys(ExposureContext.model_fields, "UNKNOWN")
        | {"privileged": "FALSE", "node_port_selected": "TRUE"}
    )
    collected = CUTOFF + timedelta(hours=2)
    evidence = ExposureEvidence(declarations=context, observed_at=collected, source_ref="record/42")
    with pytest.raises(ValueError):
        ExposureEvidence(declarations=context, observed_at=collected, source_ref=" \t")
    with pytest.raises(ValueError):
        ExposureEvidence(
            declarations=context, observed_at=collected.replace(tzinfo=None), source_ref="record/42"
        )

    report = _report(CVE)
    result = assess_findings(
        report,
        iter((sibling, ledger, current)),
        _kev(report),
        as_of=CUTOFF,
        exposures={ledger: evidence, sibling: evidence.model_copy(update={"source_ref": "old"})},
    )
    (row,) = result.findings
    assert row.inventory_observed_at == CUTOFF and row.unmatched_reason is None
    assert row.workload_exploitability == "INCONCLUSIVE"
    assert {m.identity: m.exposure for m in row.matches} == {ledger: evidence, current: None}
    assert len(row.matches) == 2
    assert CVE in row.explanation and "2" in row.explanation and "match" in row.explanation.lower()


def test_distinguish_missing_scores_from_a_published_zero() -> None:
    from kimera.container.assessment.finding_evidence import assess_findings

    report = _report(CVE)
    kev = _kev(report)
    zero = _epss(report, f"{CVE},0.00000,0.123456789123456789\n")
    absent = _epss(report, "CVE-2000-9998,0.5,0.9\n")
    for epss in (None, enrich_epss(report), absent, zero):
        result = assess_findings(report, (), kev, as_of=CUTOFF, epss=epss)
        (row,) = result.findings
        assert row.kev == kev.rows[0] and row.kev.membership == "listed"
        assert result.epss_snapshot == (epss.snapshot if epss is not None else None)
        if epss is zero:
            assert row.epss_score == Decimal("0")
            assert row.model_dump(mode="json")["epss_score"] == "0.00000"
            assert row.epss_percentile == Decimal("0.123456789123456789")
        else:
            assert (row.epss_score, row.epss_percentile) == (None, None)


def test_retain_sources_for_an_empty_scan() -> None:
    from kimera.container.assessment.finding_evidence import assess_findings

    report = _report()
    kev = _kev(report)
    epss = _epss(report, f"{CVE},0.2,0.4\n")
    result = assess_findings(report, [_ledger()], kev, as_of=CUTOFF, epss=epss)
    assert result.findings == () and result.as_of.isoformat() == CUTOFF.isoformat()
    assert (result.report_sha256, result.producer_sha256) == (
        report.report_sha256,
        report.producer_sha256,
    )
    assert result.db_updated_at == "2026-11-12T07:01:33.828310435Z"
    assert result.kev_snapshot.model_dump() == kev.model_dump(
        exclude={"report_sha256", "producer_sha256", "rows"}
    )
    assert result.kev_snapshot.catalog_sha256 == hashlib.sha256(CATALOG).hexdigest()
    assert result.kev_snapshot.date_released == "2001-02-03T13:14:15.123456789Z"
    assert result.epss_snapshot == epss.snapshot and result.epss_snapshot is not None
    assert result.epss_snapshot.score_date == "2026-11-13T04:05:06.123456789Z"


def test_reject_cross_report_and_misaligned_enrichment() -> None:
    from kimera.container.assessment.finding_evidence import assess_findings

    long_id = "CVE-2000-" + "9" * 20
    report = _report(CVE, CVE, "GHSA-example", long_id)
    kev = _kev(report)
    epss = _epss(report, f"{long_id},0.1,0.3\n")
    aligned = assess_findings(report, (), kev, as_of=CUTOFF, epss=epss)
    assert [row.kev.cve_id for row in aligned.findings] == [CVE, CVE, None, None]
    assert aligned.findings[-1].epss_score == Decimal("0.1")
    before = tuple(source.model_dump_json() for source in (report, kev, epss))
    for adapter in (kev, epss):
        a, b, c, d = adapter.rows
        for changed in (
            {"report_sha256": "0" * 64},
            {"producer_sha256": "0" * 64},
            {"rows": (a, b, c)},
            {"rows": (a, b, c, d, d)},
            {"rows": (b, a, c, d)},
            {"rows": (a, b.model_copy(update={"cve_id": None}), c, d)},
            {"rows": (a, b.model_copy(update={"cve_id": "CVE-2000-9998"}), c, d)},
            {"rows": (a, b, c.model_copy(update={"cve_id": CVE}), d)},
            {"rows": (a, b, c, d.model_copy(update={"cve_id": None if d.cve_id else long_id}))},
        ):
            altered = adapter.model_copy(update=changed)
            saved = altered.model_dump_json()
            with pytest.raises(ValueError):
                assess_findings(
                    report,
                    (),
                    altered if isinstance(altered, KevReport) else kev,
                    as_of=CUTOFF,
                    epss=altered if isinstance(altered, EpssReport) else epss,
                )
            assert saved == altered.model_dump_json()
    assert before == tuple(source.model_dump_json() for source in (report, kev, epss))
