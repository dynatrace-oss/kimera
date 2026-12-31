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

## Compare independently collected evidence

`assess_multi_provider` accepts any combination of an image report, saved
[Dynatrace reads](dynatrace-evidence.md) and explicit observations from other sources.
This example uses the `result` and `cutoff` above. The loader record identifies
the file it observed. The failed read has no resolved entity.

```pycon
>>> from datetime import timedelta
>>> from kimera.container.assessment.multi_provider import (
...     DynatraceRead,
...     Observation,
...     Scope,
...     assess_multi_provider,
... )
>>> from kimera.container.integrations.dynatrace.evidence_provider import (
...     EvidenceRequest,
...     EvidenceResult,
... )
>>> from kimera.domain.evidence_graph import ProviderRef
>>> target = ProviderRef(
...     source="inventory",
...     environment=ledger.cluster,
...     kind="pod_container",
...     native_id=f"{ledger.pod_uid}/{ledger.container_name}",
... )
>>> use = Observation(
...     claim="artifact_use",
...     subject="/opt/ledger/lib/fee.so",
...     scope=Scope(target=target),
...     assertion="PRESENT",
...     ref=ProviderRef(
...         source="loader", environment=ledger.cluster, kind="event", native_id="loader-17"
...     ),
...     observed_at=cutoff,
...     valid_from=cutoff,
...     valid_until=cutoff + timedelta(seconds=1),
... )
>>> request = EvidenceRequest(
...     environment="tenant-east",
...     family="runtime_events",
...     start=cutoff - timedelta(minutes=5),
...     end=cutoff,
... )
>>> saved = DynatraceRead(
...     request=request, result=EvidenceResult(status="denied", reason="http_403"), observed_at=cutoff
... )
>>> assessment = assess_multi_provider(as_of=cutoff, image=result, reads=[saved], observations=[use])
>>> [(o.claim, o.ref.source, o.confidence) for o in assessment.observations]
[('image_presence', 'trivy', None), ('artifact_use', 'loader', None)]
>>> assessment.reads[0].coverage, assessment.reads[0].read.result.reason
('UNAVAILABLE', 'http_403')
>>> assessment.current_indices, assessment.exploitability
((1,), 'INCONCLUSIVE')

```

Pass the collector's original `EvidenceRequest`, `EvidenceResult` and timezone-aware
collection time. For a response with native evidence, `scope` must name the recorded
entity (`target`) and `bucket`. For `runtime_events`, also give `cluster_uid`,
`namespace` and `pod_uid`. For `logs` and `traces`, add `container_name`. A saved
query that disagrees with the family, window, entity, bucket or workload predicate
raises `ValueError`. A response without a payload has no query to verify.

Each read keeps its status, reason, query metadata and untouched records when
present. `unmapped_rows` indexes records that support no normalized assertion.
`observation_indices` locates that read's assertions in `observations`. A complete
empty read says `NOT_OBSERVED` only for that query and window. Truncation yields
`PARTIAL` even with no rows. A failed read yields `UNAVAILABLE`.

For [Dynatrace vulnerability events](https://docs.dynatrace.com/docs/semantic-dictionary/model/security-events/vulnerability),
the assessment keeps the exact `vulnerability.id` as the subject and `event.id` as
the record reference. A finding must match `dt.source_entity`. An entity state
report must match `affected_entity.id`; its supplied status fields must agree on
`OPEN`. Without `event.id`, its reference names `vulnerability.id`. The source
row and timestamp distinguish snapshots of the same vulnerability. Resolved reports,
aliases and related CVEs do not establish another open finding. A Kubernetes event must
identify the queried pod. Both mappings require an event timestamp in the window.
Logs, spans and problems remain native records. None of these mappings asserts file use.

`freshness` gives each observation's state at `as_of`: `CURRENT`, `EXPIRED`,
`NOT_YET_VALID`, `NOT_YET_OBSERVED`, `NOT_YET_COLLECTED` or `UNKNOWN`.
`current_indices` includes known assertions within their half-open validity and
scope periods. Image findings lack a scan observation time in the
upstream report. Its inventory cutoff and database timestamp cannot supply one.
Completed reads describe past windows. Native timestamps retain their source
precision in the saved records. Python observation times use microseconds.
A supplied scan with no findings is `AVAILABLE`. This says nothing about workload
safety or current sensor health. `conflicts` lists the positions of current `PRESENT`
and `ABSENT` assertions with the same claim, subject and exact scope. A scoped
`NOT_OBSERVED` does not contradict a positive observation.
