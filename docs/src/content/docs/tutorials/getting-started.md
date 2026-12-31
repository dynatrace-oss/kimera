---
title: Getting started
description: A read-only first path from installation to a namespace assessment in a disposable lab cluster.
audience: New users evaluating Kimera for the first time
prerequisites:
  - Python 3.11 or later
  - Docker or another container runtime supported by kind
  - kind and kubectl installed
  - Permission to create a local disposable Kubernetes cluster
risk: Low; the lab setup creates local kind resources, while the Kimera assessment itself is read-only
expected_result: A JSON assessment report for one namespace in the disposable cluster
cleanup: Delete the demonstration namespace and run kind delete cluster --name kimera-test
---

This path uses only the published Python package and a disposable local cluster. Kimera's assessment is read-only: it lists workloads and evaluates packaged checks without changing cluster state. This page makes no claim about how long the path takes.

## 1. Install the published package

<!--quick-start-begin-->

```bash illustrative
uv tool install 'kimera[all]==0.4.6'
kimera --version
```

```text illustrative
kimera, version 0.4.6
```

<!--quick-start-end-->

The pinned version is the published release checked for this documentation. In that release, the `all` extra installs the MCP server, LLM-backed remediation support and litellm. A smaller installation is covered in [Installation](/kimera/how-to/install/).

## 2. Create a disposable cluster

```bash illustrative
kind create cluster --name kimera-test
kubectl create namespace kimera-demo
kubectl -n kimera-demo create deployment demo --image=nginx
```

The deployment exists only to give the read-only scanner one workload to examine. Use a local image or an internal mirror when network policy or registry access requires one.

## 3. Run the read-only assessment

```bash illustrative
kimera -n kimera-demo assess --json
```

The command prints a JSON document with `namespace`, `workloads_scanned`, `findings` and `summary`. A finding is evidence about the workload configuration visible to the caller; it is not proof of exploitability. Zero scanned workloads can also mean that the Deployment list failed, so inspect the command's error output before treating an empty report as a clean result.

## 4. Connect an agent when needed

The MCP server is optional for the first assessment. [Connect an agent](/kimera/tutorials/connect-an-agent/) covers the stdio and HTTP transports and their authentication limits.

## 5. Clean up

```bash illustrative
kubectl delete namespace kimera-demo
kind delete cluster --name kimera-test
```

Namespace deletion removes the demonstration deployment. Deleting the kind cluster removes the local control plane and worker containers.

## Next steps

- [First assessment](/kimera/tutorials/first-assessment/) explains the assessment and validation output in detail.
- [Authorized lab validation](/kimera/how-to/authorized-lab-validation/) is the separate mutating path for an explicitly authorized lab.
- [Operations](/kimera/how-to/operations/) covers revert and recovery after any mutating experiment.
