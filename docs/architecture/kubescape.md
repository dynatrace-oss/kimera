# Kubescape workload relevancy

`read_relevancy` reads one named `VulnerabilityManifestSummary`. Install `kimera[kev]` for the shared assessment types. Supply a Kubernetes `ApiClient` or `Configuration` for the intended cluster and read-only identity. The adapter does not load kubeconfig, enumerate resources or create RBAC.

```python
from datetime import UTC, datetime

from kubernetes.client import ApiClient, Configuration

from kimera.container.assessment.multi_provider import (
    MultiProviderAssessment,
    assess_multi_provider,
)
from kimera.container.integrations.kubescape import RelevancyRequest, read_relevancy


def compare(client: ApiClient | Configuration, request_json: str) -> MultiProviderAssessment:
    request = RelevancyRequest.model_validate_json(request_json)
    evidence = read_relevancy(client, request)
    return assess_multi_provider(as_of=datetime.now(UTC), observations=evidence.observations)
```

For example, `compare(client, request_json)` accepts this request. Replace the sample identities, including the image digest, with the values from the workload you intend to assess.

```json
{
  "environment": "east",
  "namespace": "apps",
  "allowed_namespaces": ["apps", "inventory"],
  "summary_name": "web",
  "wlid": "wlid://cluster-east/namespace-apps/deployment-web",
  "instance_id": "apiVersion-apps/v1/namespace-apps/kind-ReplicaSet/name-web-abc/containerName-web",
  "container": "web",
  "image_digest": "sha256:abababababababababababababababababababababababababababababababab",
  "advisory": "CVE-2004-0971",
  "package": "libgssapi-krb5-2",
  "version": "1.18.3-6+deb11u3",
  "profile_name": "rs-web",
  "read_sbom": true
}
```

## What each read proves

The adapter targets `spdx.softwarecomposition.kubescape.io/v1beta1`. [Kubevuln v0.3.605](https://github.com/kubescape/kubevuln/blob/e39f9f842b8b4b4c55d5422fe8284b6150b5d3c4/go.mod) pins storage v0.0.387 and k8s-interface v0.0.214. These are source versions, not a detected cluster version.

- The [workload summary](https://github.com/kubescape/storage/blob/de45e3328934056417397e7cc7f094d99bbee8cc/artifacts/vulnerabilitymanifestsummaries/01-example.yaml) links `all` and `relevant` to named manifests. Each reference has its own namespace. `severities` preserves an omitted `relevant` count separately from zero. `read_rollup` also reads the named namespace `VulnerabilitySummary` and checks its reference list without following other workloads.
- `filtered_match` requires both filtered context markers and an advisory/package entry in `spec.payload.matches`. A package URL or a package name and version can identify the package. `ignoredMatches` never supports this claim. `image_match` describes only the image. The test fixture projects the first match from the [pinned storage example](https://github.com/kubescape/storage/blob/de45e3328934056417397e7cc7f094d99bbee8cc/artifacts/vulnerabilitymanifests/01-example.yaml).
- `read_sbom` reads the optional `SBOMSyftFiltered` at the filtered reference's namespace and name. `filtered_package` identifies a package selected from observed files. It does not identify a vulnerability.
- `profile_name` selects a `ContainerProfile` in the workload namespace. Its `ready` status means learning was still in progress. The [filtered SBOM producer](https://github.com/kubescape/kubevuln/blob/e39f9f842b8b4b4c55d5422fe8284b6150b5d3c4/core/services/scan.go#L1186-L1204) copies profile completion but takes status from the image SBOM.

If the native instance ID does not distinguish rollout revisions, supply its `template_hash`. The filtered resources must carry the matching `kubescape.io/instance-template-hash`.

For completed learning, supply `capture` only from a collector that recorded which profile version produced the scan and its observed interval. Include `profile_uid`, `profile_version`, `manifest_uid`, `manifest_version`, the native `report_created_at` string and timezone-aware `start` and `end`. Versions are Kubernetes `metadata.resourceVersion` strings. A timestamp or current profile alone cannot establish that relationship. Without this record, copied `partial` completion can still establish partial learning.

`NOT_OBSERVED` means no match in the filtered report for files observed during `[start, end)`. It requires `complete` and `completed` on the bound profile. It does not cover unexecuted paths or later workloads. Source confidence remains null.

Default limits are six named GETs, 10,000 array entries across accepted native documents, 16 MiB of response bodies and ten seconds per assessment. The client does not retry or follow redirects. Oversized or inaccessible documents produce a gap instead of an empty result. `documents` retains accepted native objects, including profile paths. Treat them as provider data when sharing results.
