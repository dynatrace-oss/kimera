# Import a Trivy JSON report

`import_trivy_report(report_json, producer_json, observations=())` returns an
`ImportedReport` or raises `ValueError` without returning partial findings.
Pass JSON text or bytes, not paths. Use bytes to retain the file's exact SHA-256.

The sample reports use synthetic packages and advisories. `version.json` is
standalone Trivy output. Run this example from the repository root with `uv run python`:

```pycon
>>> import json
>>> from pathlib import Path
>>> from kimera.container.integrations.trivy_importer import import_trivy_report
>>> from kimera.domain.workload_identity import WorkloadIdentity
>>> fixtures = Path("tests/fixtures")
>>> examples = json.loads((fixtures / "workload_identity.json").read_bytes())
>>> ledger = WorkloadIdentity.model_validate(
...     examples["base"] | examples["observations"]["ledger"]["fields"]
... )
>>> sample = fixtures / "trivy"
>>> report = import_trivy_report(
...     (sample / "image.json").read_bytes(), (sample / "version.json").read_bytes(), [ledger]
... )
>>> (finding,) = report.findings
>>> finding.vulnerability_id, finding.workload.container_name
('EXAMPLE-001', 'ledger')
>>> report.db_updated_at, finding.source_pointer
('2026-11-12T07:01:33.828310435Z', '/Results/0/Vulnerabilities/0')

```

## Input and provenance

- Image: Trivy 0.70.0 `container_image`, schema 2.
- Kubernetes: the same version's detailed `Resources` array. The scanner omits
  schema version zero. Each entry describes one scan, with one `Metadata` object
  for all its `Results`. Consolidated `Findings` lack this boundary.
- Producer: `trivy version --format json` from the standalone scanner and cache
  used for the scan. Capture it at scan time without an intervening DB update.
  The caller must pair the files. Trivy does not put a shared scan ID in them.
  An image report cannot predate its DB update.
  A client cache cannot identify a server's DB. Reports with `Trivy.Server` are
  unsupported.

The report retains both input hashes, producer version, DB schema version and
the exact `VulnerabilityDB.UpdatedAt`. Each finding points to its original JSON
row and preserves its package, target, versions and Trivy severity. An absent or empty
fixed version becomes `None`. These records add no advisory data.

## Container matches

Pullable references in `Metadata.RepoDigests`, `Metadata.Reference` or the image
`ArtifactName` must agree on one digest. Tags, package targets and the image
configuration `ImageID` cannot identify a registry manifest.

Supply observations for the scan's workload and time. An image report matches
a single supplied observation with that runtime digest.
A Kubernetes report also requires the same cluster and namespace. A Pod must
match the observed Pod name. Other resources must match the workload kind and
name. Missing digests or nonunique matches leave `workload` as `None`.

Only `os-pkgs` and `lang-pkgs` image results contribute vulnerabilities.
Cluster component packages, RBAC checks, configuration and secret results
produce no rows. A failed resource scan invalidates the entire report.
An empty `findings` tuple does not establish scan coverage or workload safety.

Wire format: [image report](https://github.com/aquasecurity/trivy/blob/v0.70.0/pkg/types/report.go),
[Kubernetes resource](https://github.com/aquasecurity/trivy/blob/v0.70.0/pkg/k8s/report/report.go)
and [version metadata](https://github.com/aquasecurity/trivy/blob/v0.70.0/pkg/version/version.go).
