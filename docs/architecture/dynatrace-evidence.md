# Bounded Dynatrace evidence

The evidence provider is a Python interface for reading vulnerability findings, Kubernetes events,
problems, logs and trace spans from one authorized scope. A span does not establish that the caller
can see a complete distributed trace.

## Deployment boundary

`EvidenceDeployment` takes the HTTPS tenant origin, bearer, approved MCP server name and build,
and SHA-256 digest of the reviewed `execute-dql` input schema. The digest covers UTF-8 JSON with
sorted keys, no optional whitespace and unescaped non-ASCII characters. The fixture pins are for
offline tests only.

The deployment also supplies a Dynatrace `ProviderDescriptor`, one literal bucket, allowed
families, and the workload with its cluster UID and
[entity observations](dynatrace-entity-resolution.md).
A Kubernetes event identifies its pod. A log or span must also name the container.
Problem and vulnerability queries require a matching native entity reference.
Records without the required fields do not match.
The [gateway](https://docs.dynatrace.com/docs/dynatrace-intelligence/dynatrace-mcp) enforces the
token holder’s permissions. A locally enabled evidence family does not grant access to tenant data.

## Python API

The `mcp-server` extra provides the MCP client. An async caller passes trusted deployment data
separately from the request:

```python
from kimera.container.integrations.dynatrace.evidence_provider import (
    EvidenceDeployment,
    EvidenceRequest,
    read_evidence,
)

deployment = EvidenceDeployment.model_validate(operator_settings)
request = EvidenceRequest(environment=environment, family="logs", start=start, end=end)
result = await read_evidence(deployment, request)
```

`start` and `end` require time zones. Supported `family` values are `vulnerability_findings`,
`runtime_events` (Kubernetes events), `problems`, `logs` and `traces` (spans).
`result.status` and `result.reason` describe the read. When present, `result.evidence` contains
the exact query, bucket, resolved entity, native records and metadata.

## Query limits

The deployment sets `max_rows`, `max_bytes`, `max_elapsed_ms` and `max_lookback_seconds`.
Provider and request limits can narrow these ceilings. The byte cap covers UTF-8 JSON for
`result.evidence`, including the query and metadata. It does not cap network transfer or the
status and reason outside that payload. If the metadata alone exceeds the cap, the result is
`truncated` with no evidence payload.

Each query sets `scanLimitGBytes` and a row limit. Reaching the row limit leaves coverage
uncertain even if all the returned rows fit. A client timeout does not confirm that the backend
stopped processing.

Permission denial, truncation and malformed data are not successful empty reads. A successful empty
read means the supplied scope and time range returned no records. It does not establish that no
event occurred.
