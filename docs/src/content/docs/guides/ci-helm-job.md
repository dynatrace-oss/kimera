---
title: CI with the Helm Job
description: This guide covers the Helm Job in CI.
---

The Helm chart's Job mode runs a one-shot scan and writes its results to the pod logs, which suits a CI gate.

:::caution
`helm install` deploys a service account with cluster-wide read access and runs Kimera against the target namespace. Install it only in a cluster you own or are authorized to test. See [authorized use](/kimera/authorized-use/).
:::

## Run a scan Job

```bash
helm install kimera-scan deploy/helm/kimera \
  --namespace kimera-system --create-namespace \
  --set targetNamespace=my-app \
  --set mode=job \
  --set job.args="{assess,--json}"
```

The Job runs `kimera -n my-app assess --json`. `job.args` is a list, so pass it in Helm's brace form. The Job deletes itself `job.ttlSecondsAfterFinished` seconds after it finishes (300 by default), so collect the logs before then:

```bash
kubectl -n kimera-system logs job/<job-name>
```

## Reading the result

`assess --json` writes the findings document to stdout. A gate parses that JSON rather than the exit code. The [MCP tools](/kimera/reference/mcp-tools/) and [CLI](/kimera/reference/cli/) references describe the finding fields.

For a long-running MCP server in a cluster, see the server mode in [Helm values](/kimera/reference/helm/); its default listen host leaves the in-cluster path unverified, so Job mode is the tested route for CI.
