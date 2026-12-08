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

import csv
import gzip
import hashlib
import re
import zlib
from collections.abc import Iterator
from datetime import date, datetime
from decimal import MAX_EMAX, MIN_EMIN, ROUND_HALF_EVEN, Context, Decimal, InvalidOperation
from io import BytesIO, TextIOWrapper
from typing import Literal

from pydantic import AwareDatetime, BaseModel

from kimera.container.integrations.trivy_importer import ImportedReport

_CURRENT = (
    "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
    "https://epss.cyentia.com/epss_scores-current.csv.gz",
)
_ARCHIVE = re.compile(
    r"https://raw\.githubusercontent\.com/empiricalsec/epss_scores/"
    r"(?:(?:refs/heads/)?main|[0-9a-fA-F]{40})/"
    r"(?P<year>[0-9]{4})/epss_scores-(?P<day>[0-9]{4}-[0-9]{2}-[0-9]{2})\.csv\.gz"
)
_V1_START = date(2021, 4, 14)
_V2_START = date(2022, 2, 4)
_DELTA_PRECISION = 34
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
_NUMBER = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
_MODEL = re.compile(r"#model_version: *(v[0-9]+(?:\.[0-9]+)*)")
_PUBLICATION = re.compile(
    r"score_date: *([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-](?:[01][0-9]|2[0-3]):?[0-5][0-9]))"
)
_Scores = dict[str, tuple[Decimal, Decimal | None]]


class EpssSnapshot(BaseModel, frozen=True):
    """Source bytes and publication metadata shared by all findings."""

    source_url: str
    retrieved_at: AwareDatetime
    sha256: str
    score_date: str
    model_version: str


class EpssRow(BaseModel, frozen=True):
    """Published values for one finding, or None where evidence is absent."""

    source_pointer: str
    cve_id: str | None
    score: Decimal | None
    percentile: Decimal | None


class EpssReport(BaseModel, frozen=True):
    """Original Trivy input hashes and ordered score observations."""

    report_sha256: str
    producer_sha256: str
    snapshot: EpssSnapshot | None
    rows: tuple[EpssRow, ...]


class EpssComparison(BaseModel, frozen=True):
    """Difference between like estimates for one CVE on two dates."""

    cve_id: str
    status: Literal["unknown", "model_changed", "comparable"]
    score_delta: Decimal | None = None


def _archive_date(url: str) -> date | None:
    if url in _CURRENT:
        return None
    match = _ARCHIVE.fullmatch(url)
    if not match or match["year"] != match["day"][:4]:
        raise ValueError("expected an official EPSS daily CSV URL")
    return date.fromisoformat(match["day"])


def _header(records: Iterator[list[str]], archive_date: date | None) -> tuple[str, str, int]:
    fields = [field.strip(" ") for field in next(records, [])]
    if fields == ["cve", "epss"]:
        if archive_date is None or not _V1_START <= archive_date < _V2_START:
            raise ValueError("v1 scores require a dated archive in the v1 publication period")
        return "v1", archive_date.isoformat(), 2
    if len(fields) != 2:
        raise ValueError("expected model and score date metadata")
    model, stamp = _MODEL.fullmatch(fields[0]), _PUBLICATION.fullmatch(fields[1])
    if not model or not stamp:
        raise ValueError("invalid EPSS model or publication timestamp")
    day = datetime.fromisoformat(stamp[1]).date()
    if archive_date is not None and archive_date != day:
        raise ValueError("archive date differs from the publication timestamp")
    if [field.strip(" ") for field in next(records, [])] != ["cve", "epss", "percentile"]:
        raise ValueError("expected cve, epss and percentile columns")
    return model[1], stamp[1], 3


def _probability(token: str) -> Decimal:
    token = token.strip(" ")
    if not _NUMBER.fullmatch(token):
        raise ValueError(f"invalid EPSS numeric field: {token!r}")
    try:
        number = Decimal(token)
    except InvalidOperation as exc:
        raise ValueError(f"invalid EPSS decimal: {token!r}") from exc
    if not 0 <= number <= 1:
        raise ValueError(f"EPSS value outside [0, 1]: {token!r}")
    return number


def _read_snapshot(
    payload: bytes, source_url: str, retrieved_at: datetime, wanted: set[str]
) -> tuple[EpssSnapshot, _Scores]:
    if retrieved_at.utcoffset() is None:
        raise ValueError("retrieved_at requires a timezone")
    day = _archive_date(source_url)
    scores: _Scores = {}
    seen: set[str] = set()
    raw = BytesIO(payload)
    binary = gzip.GzipFile(fileobj=raw) if payload.startswith(b"\x1f\x8b") else raw
    try:
        with TextIOWrapper(binary, encoding="utf-8", newline="") as stream:
            records = csv.reader(stream, strict=True)
            model, published, columns = _header(records, day)
            for fields in records:
                if len(fields) != columns or not _CVE.fullmatch(fields[0]):
                    raise ValueError(f"invalid EPSS record on line {records.line_num}")
                identifier = fields[0]
                if identifier in seen:
                    raise ValueError(f"duplicate EPSS identifier: {identifier}")
                seen.add(identifier)
                score = _probability(fields[1])
                percentile = _probability(fields[2]) if columns == 3 else None
                if identifier in wanted:
                    scores[identifier] = (score, percentile)
    except (csv.Error, gzip.BadGzipFile, EOFError, zlib.error) as exc:
        raise ValueError("invalid EPSS gzip or CSV") from exc
    if not seen:
        raise ValueError("EPSS snapshot contains no scores")
    return EpssSnapshot(
        source_url=source_url,
        retrieved_at=retrieved_at,
        sha256=hashlib.sha256(payload).hexdigest(),
        score_date=published,
        model_version=model,
    ), scores


def enrich_epss(
    report: ImportedReport,
    snapshot_bytes: bytes | None = None,
    *,
    source_url: str | None = None,
    retrieved_at: datetime | None = None,
) -> EpssReport:
    """Join a supplied daily snapshot to exact CVE IDs without changing the report."""
    snapshot = None
    scores: _Scores = {}
    if snapshot_bytes is not None and source_url is not None and retrieved_at is not None:
        snapshot, scores = _read_snapshot(
            snapshot_bytes, source_url, retrieved_at, {f.vulnerability_id for f in report.findings}
        )
    elif snapshot_bytes is not None or source_url is not None or retrieved_at is not None:
        raise ValueError("supply snapshot bytes, source URL and retrieval time together")

    rows = []
    for finding in report.findings:
        identifier = finding.vulnerability_id
        score, percentile = scores.get(identifier, (None, None))
        rows.append(
            EpssRow(
                source_pointer=finding.source_pointer,
                cve_id=identifier if _CVE.fullmatch(identifier) else None,
                score=score,
                percentile=percentile,
            )
        )
    return EpssReport(
        report_sha256=report.report_sha256,
        producer_sha256=report.producer_sha256,
        snapshot=snapshot,
        rows=tuple(rows),
    )


def _delta(new: Decimal, old: Decimal) -> Decimal:
    precision = max(_DELTA_PRECISION, len(new.as_tuple().digits), len(old.as_tuple().digits))
    return Context(
        prec=precision,
        rounding=ROUND_HALF_EVEN,
        Emin=MIN_EMIN,
        Emax=MAX_EMAX,
        traps=[InvalidOperation],
    ).subtract(new, old)


def compare_epss(older: EpssReport, newer: EpssReport, cve_id: str) -> EpssComparison:
    """Compare one exact CVE on increasing publication dates."""
    if not _CVE.fullmatch(cve_id):
        raise ValueError("comparison requires an exact CVE identifier")
    if older.snapshot is not None and newer.snapshot is not None:
        if older.snapshot.score_date[:10] >= newer.snapshot.score_date[:10]:
            raise ValueError("EPSS publication dates must increase")
        previous = next((r.score for r in older.rows if r.cve_id == cve_id), None)
        current = next((r.score for r in newer.rows if r.cve_id == cve_id), None)
        if previous is not None and current is not None:
            if older.snapshot.model_version != newer.snapshot.model_version:
                return EpssComparison(cve_id=cve_id, status="model_changed")
            return EpssComparison(
                cve_id=cve_id, status="comparable", score_delta=_delta(current, previous)
            )
    return EpssComparison(cve_id=cve_id, status="unknown")
