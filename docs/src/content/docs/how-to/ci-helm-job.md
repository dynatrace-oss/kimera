---
title: CI with the Helm job
description: "Run an experimental one-shot in-cluster assessment with the Helm Job and collect its JSON output."
audience: "Operators building a CI gate in an authorized Kubernetes cluster"
prerequisites:
  - "Helm and kubectl access"
  - "A version-aligned image built and published to a registry the cluster can pull"
  - "Authorization for the target cluster and namespaces"
risk: "High; installation creates RBAC with cluster-wide read access including Secrets and namespace-scoped write access"
expected_result: "A one-shot Job writes an assessment JSON document to its logs and expires after the configured TTL"
cleanup: "Collect logs before Job expiry, then run helm uninstall kimera-scan -n kimera-system and verify the chart RBAC and Job are absent"
---

The Helm chart's Job mode runs a one-shot scan and writes its results to the pod logs, which suits a CI gate. The chart is experimental. Build and publish a version-aligned image first, then set `image.repository` and `image.tag` explicitly; the default image tag is not a verified current release.

:::caution
`helm install` deploys a service account with cluster-wide read access and runs Kimera against the target namespace. Install it only in a cluster you own or are authorized to test. See [authorized use](/kimera/explanation/authorized-use/).
:::

## Run a scan Job

| Field | Required value for the example |
|---|---|
| Target scope | One authorized cluster, the `kimera-system` release namespace and one authorized target namespace |
| Approval | Written operator authorization for the chart's cluster-wide read RBAC, namespace write RBAC and scan Job |
| Operation budget | One Helm release and one scan Job execution |
| Expected resources | The chart service account, RBAC objects and scan Job named in Helm values |
| Rollback | `helm uninstall kimera-scan -n kimera-system` |
| Cleanup verification | Helm release, scan Job, pods and chart-created RBAC are absent |

```bash illustrative
helm install kimera-scan deploy/helm/kimera \
  --namespace kimera-system --create-namespace \
  --set image.repository=registry.example.com/kimera \
  --set image.tag=0.4.6 \
  --set targetNamespace=my-app \
  --set mode=job \
  --set job.args="{assess,--json}"
```

`registry.example.com/kimera`, `0.4.6` and `my-app` are placeholders. Substitute the image actually built and published for the cluster, the matching image tag and the authorized target namespace.

The Job runs `kimera -n my-app assess --json`. `job.args` is a list, so pass it in Helm's brace form. The Job deletes itself `job.ttlSecondsAfterFinished` seconds after it finishes (300 by default), so collect the logs before then:

```bash illustrative
kubectl -n kimera-system logs job/<job-name>
```

## Remove the release

```bash illustrative
helm uninstall kimera-scan -n kimera-system
kubectl get clusterrole/kimera-reader clusterrolebinding/kimera-reader
kubectl -n my-app get role/kimera-pentest rolebinding/kimera-pentest
kubectl -n kimera-system get serviceaccount/kimera-pentest
kubectl -n kimera-system get job -l app.kubernetes.io/name=kimera
```

The fixed-name lookups are expected to report the object as not found after uninstall, and the Job selector is expected to return no resources. A fixed-name object that remains is residue or belongs to another installation; establish ownership before deleting it.

## Reading the result

`assess --json` writes the findings document to stdout. A gate parses that JSON rather than the exit code. The [MCP tools](/kimera/reference/mcp-tools/) and [CLI](/kimera/reference/cli/) references describe the finding fields.

For a long-running MCP server in a cluster, see the server mode in [Helm values](/kimera/reference/helm/); its loopback default is not a working in-cluster access path. Job mode is the preferred CI shape, but the image and chart remain experimental until a release pipeline publishes a version-aligned image.
