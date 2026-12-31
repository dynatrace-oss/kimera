---
title: Helm values
description: "Helm chart values, server and Job modes, RBAC grants and current image and listen-host limitations."
audience: "Operators reviewing the experimental in-cluster deployment chart before installation"
prerequisites:
  - "Basic Helm and Kubernetes RBAC knowledge"
risk: "None; this reference performs no operation"
expected_result: "The reader understands each chart value and the security consequences of installing it"
cleanup: "No cleanup applies"
---

The chart in `deploy/helm/kimera` runs Kimera in a cluster in one of two modes: a long-running MCP server, or a one-shot scan Job. These values configure it. The chart is experimental: its default image tag does not match the Python package version, and this tree has no image-publish workflow.

:::caution
`helm install` deploys a service account with cluster-wide read access and namespace-scoped write access, then runs Kimera against the target namespace. Installation belongs only in a cluster the operator owns or is authorized to test. [Authorized use](/kimera/explanation/authorized-use/) defines that boundary.
:::

## Values

| Key | Default | Purpose |
| --- | --- | --- |
| `image.repository` | `ghcr.io/dynatrace-oss/kimera` | Container image repository. No verified current published image exists in this tree. |
| `image.tag` | `3.0.0` | Image tag. This does not match the Python package version and must not be treated as a current release. |
| `image.pullPolicy` | `IfNotPresent` | Image pull policy. |
| `mode` | `server` | `server` for the MCP server, `job` for a one-shot scan. |
| `targetNamespace` | `default` | Namespace Kimera assesses, not where it runs. |
| `serviceAccount.create` | `true` | Create the pentest service account. |
| `serviceAccount.name` | `kimera-pentest` | Service account name. |
| `serviceAccount.annotations` | `{}` | Annotations, for example an IRSA role on EKS. |
| `rbac.create` | `true` | Create the RBAC roles and bindings. |
| `rbac.clusterReadAccess` | `true` | Cluster-wide read for reconnaissance. |
| `rbac.namespaceWriteAccess` | `true` | Namespace-scoped write for exploit and probe techniques. |
| `server.replicas` | `1` | MCP server replica count. |
| `server.port` | `8000` | Container and Service port. |
| `server.resources` | requests 100m/128Mi, limits 500m/256Mi | Server pod resources. |
| `job.args` | `["assess", "--json"]` | CLI arguments in job mode. |
| `job.ttlSecondsAfterFinished` | `300` | Seconds a finished Job is kept. |
| `job.backoffLimit` | `0` | Job retry count. |
| `env` | `[]` | Extra environment variables, for example an API key for generation. |

## Server mode

With `mode: server`, the chart creates a Deployment that runs `kimera-mcp --http` and a ClusterIP Service exposing `server.port`. The pod runs as non-root with `allowPrivilegeEscalation: false`, a read-only root filesystem, and all capabilities dropped.

The Deployment passes no listen host, and the resolved `mcp` 2.2.0 library binds streamable HTTP to `127.0.0.1` by default. Neither the chart nor the `kimera-mcp` CLI supplies a listen-host override, so the ClusterIP Service is not a working in-cluster access path by default. The Deployment also sets `KIMERA_TARGET_NAMESPACE`, which the source reads nowhere, so it does not select the scanned namespace.

The server configures no authentication: any client that reaches the HTTP endpoint can call every tool. [Connect an agent](/kimera/tutorials/connect-an-agent/) and the [safety model](/kimera/explanation/safety-model/) state the exposure boundary.

## Job mode

In `mode: job`, the chart creates a Job that runs `kimera -n <targetNamespace>` followed by `job.args`. The Job deletes itself `job.ttlSecondsAfterFinished` seconds after it finishes (300 by default), and its results are in the pod logs. [CI with the Helm job](/kimera/how-to/ci-helm-job/) gives the task procedure.

## RBAC

When `rbac.clusterReadAccess` is set, the chart grants a ClusterRole with `get`/`list` on namespaces, pods, services, endpoints, service accounts, secrets, config maps, workloads, network policies and RBAC objects, plus `create` on `selfsubjectaccessreviews`. This includes reading every Secret in the cluster. When `rbac.namespaceWriteAccess` is set, a namespace Role in `targetNamespace` grants `create` on pods and deployments, `create`/`delete`/`get` on pods and `pods/exec`, and `create`/`delete` on network policies; RBAC authorizes a dry-run request exactly like a real one, so this is not a dry-run-only grant despite the `values.yaml` comment. The service account's access level is deliberately part of the test: Kimera reports what this level of access can reach. The [safety model](/kimera/explanation/safety-model/) discusses the scope.
