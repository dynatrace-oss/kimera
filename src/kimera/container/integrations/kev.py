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
from datetime import datetime
from decimal import Decimal
from importlib.resources import files
from typing import Literal

from pydantic import AwareDatetime, BaseModel

from kimera.container.integrations.trivy_importer import ImportedReport, _invalid_constant, _object

try:
    from jsonschema import Draft7Validator, FormatChecker, ValidationError

    _FORMATS = FormatChecker(("date", "date-time"))
except (ImportError, KeyError) as exc:
    raise ImportError("KEV validation requires the kimera[kev] extra") from exc

_FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_MIRROR = re.compile(
    r"https://raw\.githubusercontent\.com/cisagov/kev-data/"
    r"(?:refs/(?:heads|tags)/)?[A-Za-z0-9][A-Za-z0-9._-]*/known_exploited_vulnerabilities\.json"
)
_SCHEMA_REVISION = "21d084304be94e74cca036e28ce1fe7b4948b955"
_SCHEMA = json.loads(
    (files(__package__) / "known_exploited_vulnerabilities_schema.json").read_bytes()
)
_VALIDATOR = Draft7Validator(_SCHEMA, format_checker=_FORMATS)
_CVE: re.Pattern[str] = re.compile(
    _SCHEMA["$defs"]["vulnerability"]["properties"]["cveID"]["pattern"]
)
_Membership = Literal["listed", "not_listed", "not_comparable"]


class KevRow(BaseModel, frozen=True):
    """Membership of one Trivy finding in the supplied snapshot."""

    source_pointer: str
    cve_id: str | None
    membership: _Membership
    federal_due_date: str | None


class KevReport(BaseModel, frozen=True):
    """Snapshot and input identities shared by all rows."""

    catalog_version: str
    date_released: str
    retrieved_at: AwareDatetime
    source_url: str
    catalog_sha256: str
    schema_revision: str
    report_sha256: str
    producer_sha256: str
    rows: tuple[KevRow, ...]


def _json_number(token: str) -> float | Decimal:
    # Draft 7 accepts 1.0 as an integer, but rounding 1.0000000000000000001 would falsify count.
    exact = Decimal(token)
    binary = float(token)
    return binary if exact == binary else exact


def enrich_kev(
    report: ImportedReport,
    catalog_bytes: bytes,
    *,
    source_url: str,
    retrieved_at: datetime,
) -> KevReport:
    """Match exact CVEs against a complete cached catalog or raise ValueError."""
    if source_url != _FEED and not _MIRROR.fullmatch(source_url):
        raise ValueError("expected an official CISA catalog JSON URL")
    if retrieved_at.utcoffset() is None:
        raise ValueError("retrieved_at requires a timezone")
    catalog = json.loads(
        catalog_bytes.decode("utf-8"),
        object_pairs_hook=_object,
        parse_constant=_invalid_constant,
        parse_float=_json_number,
    )
    try:
        _VALIDATOR.validate(catalog)
    except ValidationError as exc:
        raise ValueError(f"invalid KEV catalog at {exc.json_path}: {exc.validator}") from exc
    entries = catalog["vulnerabilities"]
    if catalog["count"] != len(entries):
        raise ValueError("KEV count differs from the number of entries")
    # The RFC 3339 library and Python's `$` patterns can accept a trailing newline.
    if catalog["dateReleased"].endswith("\n"):
        raise ValueError("invalid catalog release timestamp")
    due_dates: dict[str, str] = {}
    for entry in entries:
        cve = entry["cveID"]
        if any(value.endswith("\n") for value in (cve, *entry.get("cwes", []))):
            raise ValueError("invalid catalog identifier")
        if cve in due_dates:
            raise ValueError(f"duplicate KEV identifier: {cve}")
        due_dates[cve] = entry["dueDate"]

    rows = []
    for finding in report.findings:
        identifier = finding.vulnerability_id
        cve_id = identifier if _CVE.fullmatch(identifier) else None
        due = due_dates.get(cve_id) if cve_id is not None else None
        membership: _Membership = "not_comparable"
        if cve_id is not None:
            membership = "listed" if due is not None else "not_listed"
        rows.append(
            KevRow(
                source_pointer=finding.source_pointer,
                cve_id=cve_id,
                membership=membership,
                federal_due_date=due,
            )
        )
    return KevReport(
        catalog_version=catalog["catalogVersion"],
        date_released=catalog["dateReleased"],
        retrieved_at=retrieved_at,
        source_url=source_url,
        catalog_sha256=hashlib.sha256(catalog_bytes).hexdigest(),
        schema_revision=_SCHEMA_REVISION,
        report_sha256=report.report_sha256,
        producer_sha256=report.producer_sha256,
        rows=tuple(rows),
    )
