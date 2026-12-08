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
from datetime import datetime
from importlib.metadata import requires
from importlib.resources import files
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from packaging.requirements import Requirement

from kimera.container.integrations.trivy_importer import ImportedReport, import_trivy_report
from kimera.domain.workload_identity import WorkloadIdentity

if TYPE_CHECKING:
    from kimera.container.integrations.kev import KevReport

FIXTURES = Path(__file__).parent / "fixtures"
CATALOG = (FIXTURES / "kev/catalog.json").read_bytes()
LISTED = "CVE-2000-9999999999"
UNLISTED = "CVE-2000-9999999998"
SCHEMA_PIN = "21d084304be94e74cca036e28ce1fe7b4948b955"
SOURCE = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MIRROR = f"https://raw.githubusercontent.com/cisagov/kev-data/{SCHEMA_PIN}/known_exploited_vulnerabilities.json"
RETRIEVED = datetime.fromisoformat("2001-02-04T06:00:00-05:00")


def _report(*identifiers: str, observations: tuple[WorkloadIdentity, ...] = ()) -> ImportedReport:
    image = json.loads((FIXTURES / "trivy/image.json").read_bytes())
    result = image["Results"][0]
    original = result["Vulnerabilities"][0]
    result["Vulnerabilities"] = [original | {"VulnerabilityID": value} for value in identifiers]
    return import_trivy_report(
        json.dumps(image), (FIXTURES / "trivy/version.json").read_bytes(), observations
    )


def _enrich(
    report: ImportedReport,
    catalog: bytes = CATALOG,
    *,
    source_url: str = SOURCE,
    retrieved_at: datetime = RETRIEVED,
) -> "KevReport":
    from kimera.container.integrations.kev import enrich_kev

    return enrich_kev(report, catalog, source_url=source_url, retrieved_at=retrieved_at)


def test_reject_invalid_catalogs_before_matching() -> None:
    report = _report()
    catalog = json.loads(CATALOG)
    row = catalog["vulnerabilities"][0]
    other = row | {"cveID": UNLISTED}
    bad_rows = [
        row,
        {k: v for k, v in other.items() if k != "requiredAction"},
        other | {"cwes": ["not-a-CWE"]},
        other | {"cwes": ["CWE-123\n"]},
        other | {"cveID": LISTED + "\n"},
        other | {"dateAdded": "2001-02-29"},
        other | {"dueDate": "yesterday"},
        other | {"notes": 17},
    ]
    bad_documents = [
        *(catalog | {"count": 2, "vulnerabilities": [row, bad]} for bad in bad_rows),
        catalog | {"dateReleased": "2001-02-29T00:00:00Z"},
        catalog | {"dateReleased": "2001-02-01T00:00:00"},
        catalog | {"dateReleased": "2001-02-01T00:00:00Z\n"},
        catalog | {"count": True},
        catalog | {"count": 2},
        {k: v for k, v in catalog.items() if k != "catalogVersion"},
        [],
    ]
    for raw in [
        *(json.dumps(doc).encode() for doc in bad_documents),
        CATALOG.replace(b'"count": 1', b'"count": 1.0000000000000000001'),
        CATALOG.replace(b'"count":', b'"count": 1, "count":'),
        CATALOG.replace(b'"notes":', b'"notes": "earlier", "notes":'),
        *(
            CATALOG.replace(b'"notes":', b'"extension": ' + n + b', "notes":')
            for n in [b"NaN", b"Infinity", b"-Infinity"]
        ),
        CATALOG + b"{}",
        b"\xff",
    ]:
        with pytest.raises(ValueError):
            _enrich(report, raw)


def test_preserve_provenance_for_empty_and_historical_inputs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def offline(*args: object, **kwargs: object) -> None:
        pytest.fail("enrichment attempted external I/O")

    for path in ("socket.getaddrinfo", "socket.socket.connect", "subprocess.Popen", "os.system"):
        monkeypatch.setattr(path, offline)
    report = _report()
    raw = CATALOG.replace(b'"count": 1', b'"$schema": "https://example.invalid/", "count": 1.0')
    for source in (
        SOURCE,
        MIRROR,
        MIRROR.replace(SCHEMA_PIN, "develop"),
        MIRROR.replace(SCHEMA_PIN, "refs/heads/develop"),
    ):
        result = _enrich(report, raw, source_url=source)
        assert result.model_dump() == {
            "catalog_version": "2001.02.03",
            "date_released": "2001-02-03T13:14:15.123456789Z",
            "retrieved_at": RETRIEVED,
            "source_url": source,
            "catalog_sha256": hashlib.sha256(raw).hexdigest(),
            "schema_revision": SCHEMA_PIN,
            "report_sha256": report.report_sha256,
            "producer_sha256": report.producer_sha256,
            "rows": (),
        }
        assert _enrich(report, raw, source_url=source) == result
        assert (
            _enrich(report, raw + b"\n", source_url=source).catalog_sha256 != result.catalog_sha256
        )
    with pytest.raises(ValueError):
        _enrich(report, retrieved_at=RETRIEVED.replace(tzinfo=None))
    for invalid_url in (
        SOURCE.replace("https:", "http:"),
        SOURCE.replace(".gov/", ".gov.example/"),
        SOURCE + "?download=1",
        MIRROR.replace("cisagov", "unofficial"),
        MIRROR.replace("kev-data/", "kev-data/other/path/"),
        MIRROR.replace("/known_", "/../known_"),
        MIRROR + "#metadata",
    ):
        with pytest.raises(ValueError):
            _enrich(report, source_url=invalid_url)


def test_distinguish_exact_membership_from_an_unavailable_cve() -> None:
    near = [LISTED.lower(), " " + LISTED, LISTED + "\n", "CVE-２０００-9999", "GHSA-example"]
    report = _report(LISTED, UNLISTED, LISTED, *near)
    rows = _enrich(report).rows
    assert [r.source_pointer for r in rows] == [f.source_pointer for f in report.findings]
    assert [(r.membership, r.cve_id, r.federal_due_date) for r in rows] == [
        ("listed", LISTED, "2001-02-28"),
        ("not_listed", UNLISTED, None),
        ("listed", LISTED, "2001-02-28"),
        *(("not_comparable", None, None) for _ in near),
    ]
    empty = json.dumps(json.loads(CATALOG) | {"count": 0, "vulnerabilities": []}).encode()
    assert _enrich(report, empty).rows[0].membership == "not_listed"


def test_limit_serialized_evidence_to_catalog_membership() -> None:
    identities = json.loads((FIXTURES / "workload_identity.json").read_bytes())
    ledger = WorkloadIdentity.model_validate(
        identities["base"] | identities["observations"]["ledger"]["fields"]
    )
    report = _report(LISTED, observations=(ledger,))
    assert report.findings[0].workload == ledger
    before = report.model_dump_json()
    catalog = json.loads(CATALOG)
    incident = "the workload was exploited"
    catalog["vulnerabilities"][0]["notes"] = incident
    serialized = _enrich(report, json.dumps(catalog).encode()).model_dump_json()
    result = json.loads(serialized)
    assert set(result) == {
        "catalog_version",
        "date_released",
        "retrieved_at",
        "source_url",
        "catalog_sha256",
        "schema_revision",
        "report_sha256",
        "producer_sha256",
        "rows",
    }
    assert result["rows"] == [
        {
            "source_pointer": "/Results/0/Vulnerabilities/0",
            "cve_id": LISTED,
            "membership": "listed",
            "federal_due_date": "2001-02-28",
        }
    ]
    assert "Synthetic" not in json.dumps(result)
    for forbidden in (
        incident,
        "workload_exploited",
        "workload_exploitation",
        "exploitation_observed",
    ):
        assert forbidden not in serialized.casefold()
    assert report.model_dump_json() == before


def test_install_the_adapter_as_an_extra() -> None:
    dependencies = [Requirement(r) for r in requires("kimera") or []]
    validators = {"jsonschema", "rfc3339-validator"}
    for extra in ("", "kev", "all"):
        enabled = {
            r.name for r in dependencies if not r.marker or r.marker.evaluate({"extra": extra})
        }
        assert enabled & validators == (validators if extra else set())
    schema = files("kimera.container.integrations") / "known_exploited_vulnerabilities_schema.json"
    assert hashlib.sha256(schema.read_bytes()).hexdigest() == (
        "0d5865c98694c5bfba2c78a26caf814f406b3fce8bfb81bef79e99c7f288b0e7"
    )
    with pytest.raises(ValueError):
        _enrich(_report(), CATALOG.replace(b"T13:14:15.123456789Z", b"T25:14:15Z"))
