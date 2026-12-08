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

import gzip
import hashlib
import json
from datetime import datetime
from decimal import Decimal
from pathlib import Path

import pytest

from kimera.container.integrations.trivy_importer import ImportedReport, import_trivy_report

TRIVY = Path(__file__).parent / "fixtures" / "trivy"
CVE = "CVE-2021-1234"
OTHER = "CVE-2021-12345"
CURRENT = "https://epss.cyentia.com/epss_scores-current.csv.gz"
ARCHIVE = "https://raw.githubusercontent.com/empiricalsec/epss_scores/main"
RETRIEVED = datetime.fromisoformat("2026-12-08T17:11:23+01:00")
STAMP = "2024-06-02T03:04:05.123456789+0000"
MODEL = "v2023.03.01"
V1 = f"cve,epss\n{CVE},0.2500\n".encode()


def _report(*identifiers: str) -> ImportedReport:
    image = json.loads((TRIVY / "image.json").read_bytes())
    result = image["Results"][0]
    original = result["Vulnerabilities"][0]
    result["Vulnerabilities"] = [original | {"VulnerabilityID": value} for value in identifiers]
    return import_trivy_report(json.dumps(image), (TRIVY / "version.json").read_bytes())


def _daily(score: str = "0.25", stamp: str = STAMP, model: str = MODEL) -> bytes:
    return (
        f"#model_version:{model}, score_date:{stamp}\ncve, epss, percentile\n{CVE}, {score}, 0.80\n"
    ).encode()


def _url(day: str) -> str:
    return f"{ARCHIVE}/{day[:4]}/epss_scores-{day}.csv.gz"


def test_preserve_modern_snapshot_provenance(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("offline enrichment attempted external I/O")

    for path in ("socket.socket.connect", "socket.getaddrinfo", "subprocess.Popen", "os.system"):
        monkeypatch.setattr(path, forbidden)
    from kimera.container.integrations.epss import enrich_epss

    for report in (_report(), _report(CVE)):
        for supplied in (_daily(), gzip.compress(_daily(), mtime=0)):
            archive = _url(STAMP[:10])
            for url in (
                CURRENT,
                CURRENT.replace("cyentia", "empiricalsecurity"),
                archive,
                archive.replace("/main/", "/refs/heads/main/"),
                archive.replace("/main/", "/f5577d5fc15c28e51b66ae04e4e72e1aa249af6e/"),
            ):
                result = enrich_epss(report, supplied, source_url=url, retrieved_at=RETRIEVED)
                assert result.report_sha256 == report.report_sha256
                assert result.producer_sha256 == report.producer_sha256
                snapshot = result.snapshot
                assert snapshot is not None
                assert snapshot.sha256 == hashlib.sha256(supplied).hexdigest()
                assert (snapshot.source_url, snapshot.retrieved_at) == (url, RETRIEVED)
                assert (snapshot.score_date, snapshot.model_version) == (STAMP, MODEL)
                assert [(r.score, r.percentile) for r in result.rows] == [
                    (Decimal("0.25"), Decimal("0.80")) for _ in report.findings
                ]


def test_retain_v1_scores_from_dated_archives() -> None:
    from kimera.container.integrations.epss import enrich_epss

    for day in ("2021-04-14", "2022-02-03"):
        for body in (V1, gzip.compress(V1, mtime=0)):
            report = enrich_epss(_report(CVE), body, source_url=_url(day), retrieved_at=RETRIEVED)
            assert report.snapshot is not None
            assert (report.snapshot.score_date, report.snapshot.model_version) == (day, "v1")
            assert report.snapshot.sha256 == hashlib.sha256(body).hexdigest()
            (row,) = report.rows
            assert (row.score, row.percentile) == (Decimal("0.2500"), None)


def test_distinguish_zero_scores_from_missing_evidence() -> None:
    from kimera.container.integrations.epss import enrich_epss

    report = _report(CVE, OTHER, CVE, CVE.lower(), "GHSA-abcd", " " + CVE, CVE + "\n")
    original = report.model_dump()
    result = enrich_epss(report, _daily("0"), source_url=CURRENT, retrieved_at=RETRIEVED)
    assert [r.cve_id for r in result.rows] == [CVE, OTHER, CVE, None, None, None, None]
    assert [r.score for r in result.rows] == [0, None, 0, None, None, None, None]
    assert [r.percentile for r in result.rows] == [Decimal(".8"), None, Decimal(".8")] + [None] * 4
    unknown = enrich_epss(report)
    assert unknown.snapshot is None
    assert [r.cve_id for r in unknown.rows] == [r.cve_id for r in result.rows]
    assert all(r.score is None and r.percentile is None for r in unknown.rows)
    for observed in (result, unknown):
        assert [r.source_pointer for r in observed.rows] == [
            f.source_pointer for f in report.findings
        ]
    assert original == report.model_dump()


def test_reject_invalid_snapshots_atomically() -> None:
    from kimera.container.integrations.epss import enrich_epss

    valid = _daily()
    invalid_rows = [
        f"{OTHER},1.0000000000000000000000000001,0",
        f"{OTHER},1,-1e-500",
        f"{OTHER},NaN,0",
        f"{OTHER},0,Infinity",
        f"{OTHER},0,",
        f"{OTHER},0",
        f"{OTHER},0,0,x",
        f"{CVE},0,0",
        f"{OTHER},0,0\n{OTHER},0,0",
        f" {OTHER},0,1",
        "cve-2021-9999,0,1",
        "CVE-２０２１-9999,0,1",
        'CVE-2021-9999,0,"1',
    ]
    cases: list[tuple[bytes | None, str | None, datetime | None]] = [
        (valid + row.encode(), CURRENT, RETRIEVED) for row in invalid_rows
    ]
    cases.extend(
        [
            (None, CURRENT, None),
            (None, None, RETRIEVED),
            (None, CURRENT, RETRIEVED),
            (valid, None, RETRIEVED),
            (valid, CURRENT, None),
            (valid, CURRENT, RETRIEVED.replace(tzinfo=None)),
            (valid, "https://example.org/epss_scores-current.csv.gz", RETRIEVED),
            (valid, _url("2024-06-01"), RETRIEVED),
            (valid, _url(STAMP[:10]).replace("/2024/", "/2023/"), RETRIEVED),
            (valid, _url(STAMP[:10]).replace("/main/", "/main/beta_scores/"), RETRIEVED),
            (valid, _url(STAMP[:10]).replace("/main/", "/feature/"), RETRIEVED),
            (valid, _url(STAMP[:10]).replace("/main/", "/f5577d5/"), RETRIEVED),
            (V1, _url("2021-04-13"), RETRIEVED),
            (V1, _url("2022-02-04"), RETRIEVED),
            (V1, CURRENT, RETRIEVED),
            (V1, _url("2021-04-14").replace("https:", "http:"), RETRIEVED),
            (V1, _url("2021-04-14").replace("/empiricalsec/", "/mirror/"), RETRIEVED),
            (valid.split(b"\n", 1)[1], CURRENT, RETRIEVED),
            (valid.replace(b"percentile", b"epss"), CURRENT, RETRIEVED),
            (valid.replace(b"#model_version:", b"#unknown:"), CURRENT, RETRIEVED),
            (valid.replace(MODEL.encode(), b""), CURRENT, RETRIEVED),
            (valid.replace(b"+0000", b""), CURRENT, RETRIEVED),
            (valid.replace(b"06-02T", b"02-30T"), CURRENT, RETRIEVED),
            (b"", CURRENT, RETRIEVED),
            (valid + b"\xff", CURRENT, RETRIEVED),
            (gzip.compress(valid)[:-1], CURRENT, RETRIEVED),
        ]
    )
    for report in (_report(CVE), _report()):
        for body, url, when in cases:
            with pytest.raises(ValueError):
                enrich_epss(report, body, source_url=url, retrieved_at=when)


def test_separate_model_changes_from_score_changes() -> None:
    from kimera.container.integrations.epss import compare_epss, enrich_epss

    duplicate = _report(CVE, OTHER, CVE)
    duplicate = duplicate.model_copy(
        update={"findings": (*duplicate.findings, duplicate.findings[0])}
    )
    newer = enrich_epss(duplicate, _daily("0"), source_url=CURRENT, retrieved_at=RETRIEVED)
    assert [r.source_pointer for r in newer.rows] == [f.source_pointer for f in duplicate.findings]
    before = STAMP.replace("06-02", "06-01")
    older = enrich_epss(
        duplicate, _daily("0.812", before), source_url=CURRENT, retrieved_at=RETRIEVED
    )
    v1 = enrich_epss(duplicate, V1, source_url=_url("2022-02-03"), retrieved_at=RETRIEVED)
    high_precision = enrich_epss(
        duplicate,
        _daily("0.987654321098765432109876543210987"),
        source_url=CURRENT,
        retrieved_at=RETRIEVED,
    )
    other_only = enrich_epss(
        _report(OTHER),
        _daily().replace(CVE.encode(), OTHER.encode()),
        source_url=CURRENT,
        retrieved_at=RETRIEVED,
    )
    tiny = enrich_epss(
        duplicate, _daily("5e-35", before), source_url=CURRENT, retrieved_at=RETRIEVED
    )
    assert tiny.rows[0].score == Decimal("5e-35")
    for published, expected in (
        ("0.5", "0.5"),
        ("0.5000000000000000000000000000000001", "0.5"),
        ("0.500000000000000000000000000000000001", "0.499999999999999999999999999999999951"),
    ):
        latest = enrich_epss(
            duplicate, _daily(published), source_url=CURRENT, retrieved_at=RETRIEVED
        )
        assert latest.rows[0].score == Decimal(published)
        assert compare_epss(tiny, latest, CVE).score_delta == Decimal(expected)
    for first, last, key, status, delta in (
        (older, newer, CVE, "comparable", Decimal("-0.812")),
        (older, high_precision, CVE, "comparable", Decimal("0.175654321098765432109876543210987")),
        (v1, older, CVE, "model_changed", None),
        (v1, older, OTHER, "unknown", None),
        (older, newer, OTHER, "unknown", None),
        (older, other_only, CVE, "unknown", None),
        (older, other_only, OTHER, "unknown", None),
        (enrich_epss(duplicate), newer, CVE, "unknown", None),
    ):
        comparison = compare_epss(first, last, key)
        assert (comparison.status, comparison.score_delta) == (status, delta)
    for first, last in ((newer, older), (newer, newer)):
        with pytest.raises(ValueError):
            compare_epss(first, last, CVE)
    with pytest.raises(ValueError):
        compare_epss(older, newer, CVE.lower())
