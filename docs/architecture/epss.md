# EPSS scores for Trivy findings

`enrich_epss` matches imported findings to an offline [FIRST daily file][data].
It accepts plain CSV or gzip bytes with a source URL and a timezone-aware
retrieval time. It does not open the URL. The example uses synthetic scores
and runs from the repository root.

The [EPSS score][epss] estimates the probability of observing exploitation
of that CVE anywhere in the next 30 days. The percentile is the fraction
of scored CVEs with the same or a lower score that day. Neither number
measures severity, guarantees exploitation or proves a workload was attacked.

```pycon
>>> from datetime import UTC, datetime
>>> from pathlib import Path
>>> from kimera.container.integrations.epss import enrich_epss
>>> from kimera.container.integrations.trivy_importer import import_trivy_report
>>> fixtures = Path("tests/fixtures/trivy")
>>> image = (fixtures / "image.json").read_bytes()
>>> report = import_trivy_report(
...     image.replace(b"EXAMPLE-001", b"CVE-2021-1234"),
...     (fixtures / "version.json").read_bytes(),
... )
>>> csv = (
...     b"#model_version:v2023.03.01,score_date:2024-06-02T03:04:05Z\n"
...     b"cve,epss,percentile\nCVE-2021-1234,0.12,0.80\n"
... )
>>> url = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
>>> result = enrich_epss(
...     report,
...     csv,
...     source_url=url,
...     retrieved_at=datetime(2024, 6, 3, tzinfo=UTC),
... )
>>> (row,) = result.rows
>>> row.source_pointer, row.score, row.percentile
('/Results/0/Vulnerabilities/0', Decimal('0.12'), Decimal('0.80'))
>>> enrich_epss(report).rows[0].score is None
True

```

Rows retain finding order and pointers, including repeated CVEs. Only an
exact CVE ID can match. A missing score is `None`. A published zero remains
zero. The two Trivy hashes identify the input report and its producer file.

`snapshot.sha256` covers the supplied bytes, including gzip headers when
present. `score_date` retains the published timestamp text. A v1 file from
the [dated archive][archive] has only a date and score. Its filename supplies
the date and its percentile is `None`. Archive URLs must point directly to
the year directory on `main`, `refs/heads/main` or a full commit SHA.
A malformed row invalidates the entire file, even when no finding matches it.

`compare_epss(older, newer, cve_id)` requires increasing publication dates
when both dates are known. With two scores from one model it returns
`comparable` and `score_delta` (newer minus older). A model change returns
`model_changed` without a delta. A missing score returns `unknown`.

The published values remain exact decimals. Only `score_delta` is rounded.
Its precision is 34 significant digits or the longer input coefficient,
whichever has more digits. A tie rounds to the nearest even final digit.
For example, `0.5` minus `5e-35` rounds to `0.5`.

[data]: https://www.first.org/epss/data
[archive]: https://github.com/empiricalsec/epss_scores
[epss]: https://www.first.org/epss/
