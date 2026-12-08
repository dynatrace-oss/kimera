# Report the evidence for an image finding

`assess_findings` explains each imported Trivy package finding in scan order.
`PRESENT` means Trivy reported the advisory for that package version in the image.
A digest match identifies a container observed at or before the inventory cutoff.
Workload exploitability remains `INCONCLUSIVE`, even with a match, a KEV listing
and a published EPSS score. None of these records shows reachability or an incident.

The function accepts an [imported scan and inventory observations](trivy-importer.md),
a [KEV report](kev.md) and an optional [EPSS report](epss.md). It requires `kimera[kev]`.
Both input hashes, row counts, ordered source pointers and comparable CVE IDs
must agree with the scan. A mismatch raises `ValueError`. The service expects the
adapters' results. It does not authenticate snapshots or reread their bytes.

The example uses repository fixtures and makes no service calls. From the repository
root, it runs with `uv run --offline --no-sync python -m doctest docs/architecture/finding-evidence.md`.

```pycon
>>> import json
>>> from datetime import datetime
>>> from pathlib import Path
>>> from kimera.container.assessment.exposure import ExposureContext
>>> from kimera.container.assessment.finding_evidence import ExposureEvidence, assess_findings
>>> from kimera.container.integrations.kev import enrich_kev
>>> from kimera.container.integrations.trivy_importer import import_trivy_report
>>> from kimera.domain.workload_identity import WorkloadIdentity
>>> fixtures = Path("tests/fixtures")
>>> report = import_trivy_report(
...     (fixtures / "trivy/image.json").read_bytes(),
...     (fixtures / "trivy/version.json").read_bytes(),
... )
>>> inventory = json.loads((fixtures / "workload_identity.json").read_bytes())
>>> ledger = WorkloadIdentity.model_validate(
...     inventory["base"] | inventory["observations"]["ledger"]["fields"]
... )
>>> cutoff = datetime.fromisoformat("2026-11-12T10:00:00Z")
>>> kev = enrich_kev(
...     report,
...     (fixtures / "kev/catalog.json").read_bytes(),
...     retrieved_at=cutoff,
...     source_url="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
... )
>>> declarations = ExposureContext.model_validate(
...     dict.fromkeys(ExposureContext.model_fields, "UNKNOWN") | {"host_network": "FALSE"}
... )
>>> exposure = ExposureEvidence(
...     declarations=declarations,
...     observed_at=datetime.fromisoformat("2026-11-12T12:15:00Z"),
...     source_ref="example/ledger-pod-record",
... )
>>> result = assess_findings(report, [ledger], kev, as_of=cutoff, exposures={ledger: exposure})
>>> (row,) = result.findings
>>> row.vulnerability_id, row.image_presence, row.workload_exploitability
('EXAMPLE-001', 'PRESENT', 'INCONCLUSIVE')
>>> row.kev.membership, row.epss_score, row.source_pointer
('not_comparable', None, '/Results/0/Vulnerabilities/0')
>>> (match,) = row.matches
>>> match.identity == ledger, match.exposure.source_ref, match.exposure.declarations.host_network
(True, 'example/ledger-pod-record', 'FALSE')

```

`as_of` applies only to inventory. `inventory_observed_at` records the latest
in-scope observation at or before that cutoff, even without a match.
The service attaches exposure only to the full matching `WorkloadIdentity`.
`exposure.observed_at` and `source_ref` identify a separate declaration record.
`exposure=None` means no record was supplied for that observation, not that any declaration was false.

KEV membership and EPSS scores describe the advisory, not the matched container.
`epss_score=None` means no published value was supplied. A published zero remains an exact decimal.
`kev_snapshot` and `epss_snapshot` retain the supplied snapshot references. The Trivy report and
producer hashes, database timestamp and cutoff remain available with zero rows.
An empty result does not establish that the inventory is clean.
