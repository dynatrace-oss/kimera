# Check Trivy findings against a cached CISA catalog

`kimera[kev]` adds `enrich_kev(report, catalog_bytes, *, source_url, retrieved_at)`.
It reads the supplied bytes without contacting CISA, a registry or a cluster.

Run this example from the repository root. It substitutes the synthetic catalog’s
CVE for the sample image’s advisory ID in memory to show a listed finding.

```pycon
>>> from datetime import datetime
>>> from pathlib import Path
>>> from kimera.container.integrations.kev import enrich_kev
>>> from kimera.container.integrations.trivy_importer import import_trivy_report
>>> fixtures = Path("tests/fixtures")
>>> image = (fixtures / "trivy/image.json").read_bytes()
>>> example = image.replace(b'"EXAMPLE-001"', b'"CVE-2000-9999999999"', 1)
>>> report = import_trivy_report(example, (fixtures / "trivy/version.json").read_bytes())
>>> catalog = (fixtures / "kev/catalog.json").read_bytes()
>>> source = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
>>> evidence = enrich_kev(
...     report,
...     catalog,
...     source_url=source,
...     retrieved_at=datetime.fromisoformat("2001-02-04T06:00:00-05:00"),
... )
>>> (row,) = evidence.rows
>>> row.source_pointer, row.membership, row.cve_id, row.federal_due_date
('/Results/0/Vulnerabilities/0', 'listed', 'CVE-2000-9999999999', '2001-02-28')
>>> evidence.date_released
'2001-02-03T13:14:15.123456789Z'

```

Each row retains its Trivy JSON pointer and position. `listed` means the exact
CVE appears in this snapshot. `not_listed` means it is absent from this snapshot.
`not_comparable` means the finding ID does not match the catalog’s CVE syntax.
Only a listed CVE has a federal due date. Membership does not establish that a
workload was exploited or set a remediation deadline for other organizations.

The result records the catalog version, exact release timestamp, retrieval time,
source URL and SHA-256 of the original bytes. It retains the schema revision and
the Trivy report and producer hashes even when the report has no findings.
The source must identify the CISA JSON feed or the root catalog on the official
`raw.githubusercontent.com/cisagov/kev-data` mirror. The caller supplies the URL
and retrieval time. Neither authenticates the bytes.

Every entry must satisfy the [pinned CISA Draft 7 schema](https://github.com/cisagov/kev-data/blob/21d084304be94e74cca036e28ce1fe7b4948b955/known_exploited_vulnerabilities_schema.json).
Invalid dates, incomplete entries, duplicate JSON keys or CVEs, and a count
that differs from the array length raise `ValueError` before any rows are returned.
