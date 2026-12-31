---
title: Operator runbook
description: Install, check, troubleshoot and remove the Kimera operator on an authorized test cluster.
audience: Operators installing the Kimera controller on a cluster they are authorized to test
prerequisites:
  - Written authorization to install cluster-scoped objects on the target cluster
  - kubectl access with rights to create CRDs, ClusterRoles, ValidatingAdmissionPolicies and namespaces
  - The release assets install.yaml and crd-schemas.tar.gz for the controller version
  - A trust bundle and the runner service-account names for the target
risk: High; the install creates CRDs, cluster-wide RBAC and admission policies, and the operator can later change workloads in the managed namespace
expected_result: Two operator replicas are ready in kimera-system, and the CRDs and the trust-bundle ConfigMap exist
cleanup: Delete the Kimera custom resources, the operator objects, the trust-bundle ConfigMap and the CRDs, then check that no kimera.dev object remains
---

:::caution
Install the operator only on a cluster you own or have written permission to test. The install adds cluster-scoped RBAC and admission policies. Use a disposable kind cluster first: see [Local kind quickstart](/kimera/tutorials/local-kind-quickstart/).
:::

## What the release contains

`install.yaml` bundles the CRDs, the admission policies, the ClusterRoles and bindings, the RoleBindings, the ServiceAccounts, the runner NetworkPolicy and the operator Deployment (`RELEASING.md:54`). It does not hold the trust-bundle ConfigMap or the runner allowlist. Both values are cluster-specific, so you supply them before the operator starts.

## Required CRDs

The operator needs these eleven CRDs from `controller/config/crd/bases/`:

- `validation.kimera.dev`: `validationruns`, `validationrecipes`, `validationapprovals`, `approvalnonces`, `emergencycontrols`, `targetquarantines`, `runrecoveryrecords`, `operationoutputs`
- `remediation.kimera.dev`: `remediationplans`
- `evidence.kimera.dev`: `evidencebundles`, `providerbindings`

## Required RBAC

The operator runs as the `kimera-controller` ServiceAccount in `kimera-system`. The files in `controller/config/rbac/` grant it:

- cluster-scoped reads through `kimera-controller-cluster`
- operator-namespace rights through `kimera-controller-operator`
- target-namespace rights through `kimera-controller-managed`, bound by a RoleBinding in each managed namespace
- nonce retention through `kimera-controller-nonce-retention`

Runner ServiceAccounts live in the managed namespace, one per class: `api-observer`, `connectivity-probe`, `boundary-probe` and `measurement`. The permission matrix in `controller/config/rbac/permission-matrix.yaml` is the source for these files and names `unguard` as the managed namespace. Edit the rendered namespace for your target before you apply.

## Prepare the cluster-specific values

1. Create the operator and managed namespaces.
2. Read the UID of the `kube-system` namespace and of each managed namespace.
3. Create the trust-bundle ConfigMap with key `bundle.json`.
4. Add the environment variables to the Deployment.

```bash illustrative
kubectl create namespace kimera-system
kubectl get namespace kube-system -o jsonpath='{.metadata.uid}'
kubectl get namespace unguard -o jsonpath='{.metadata.uid}'
kubectl -n kimera-system create configmap kimera-trust-bundle --from-file=bundle.json=./bundle.json
```

The Deployment mounts the ConfigMap `kimera-trust-bundle` at `/etc/kimera/trust` and sets `KIMERA_TRUST_BUNDLE_PATH=/etc/kimera/trust/bundle.json` (`controller/config/manager/deployment.yaml:30`). The operator exits when the path is unset.

Set these variables on the `operator` container:

| Variable | Value |
|---|---|
| `KIMERA_CLUSTER_UID` | UID of the `kube-system` namespace |
| `KIMERA_MANAGED_NAMESPACES` | `name=uid`, comma-separated |
| `KIMERA_RUNNER_SERVICE_ACCOUNTS` | `class=name` pairs, comma-separated |

Example for the four runner classes:

```text illustrative
api-observer=kimera-runner-api-observer,connectivity-probe=kimera-runner-connectivity-probe,boundary-probe=kimera-runner-boundary-probe,measurement=kimera-runner-measurement
```

At least one runner pair is required, and a duplicate pair is rejected (`controller/internal/operatorconfig/config.go:121`).

### Client rate settings

The operator reads two Kubernetes client rate settings. Each flag takes its default from the environment variable. A flag given on the command line overrides the variable.

| Flag | Environment variable | Default | Maximum |
|---|---|---|---|
| `--client-qps` | `KIMERA_CLIENT_QPS` | 5 | 1000 |
| `--client-burst` | `KIMERA_CLIENT_BURST` | 10 | 2000 |

QPS must be above 0. Burst must be at least 1 (`controller/internal/operatorconfig/config.go:124`, `:127`).

## Install

Apply `install.yaml` after the ConfigMap exists and the variables are set in the Deployment.

```bash illustrative
kubectl apply -f install.yaml
kubectl -n kimera-system rollout status deployment/kimera-operator
```

The operator holds the `kimera-controller-leader` Lease in `kimera-system`, so only one replica reconciles at a time. The Deployment sets `replicas: 2` (`controller/config/manager/deployment.yaml:8`) and a PodDisruptionBudget keeps one replica available during node drains. The standby replica waits for the Lease and takes over within the Lease duration after the leader stops.

## Check the install

```bash illustrative
kubectl -n kimera-system get deployment kimera-operator
kubectl -n kimera-system logs deployment/kimera-operator
kubectl get crd | grep kimera.dev
```

The pod serves `/healthz` and `/readyz` on port 8081 and metrics on port 8443.

## Failures

| Symptom | Check | Action |
|---|---|---|
| Pod restarts and the log shows `operator exited` | `kubectl -n kimera-system logs deployment/kimera-operator` | Read the `error` field. It names the failed check, for example `validate config: trust bundle path is required`. |
| `trust bundle path is required` | The env var `KIMERA_TRUST_BUNDLE_PATH` on the container | Set it to the mounted `bundle.json` path. |
| Pod stays in `ContainerCreating` with a mount error | `kubectl -n kimera-system get configmap kimera-trust-bundle` | Create the ConfigMap with key `bundle.json`. |
| `at least one runner service account is required` or `runner service account ... is invalid` | `KIMERA_RUNNER_SERVICE_ACCOUNTS` | Use `class=name` pairs with valid names and no duplicates. |
| `managed namespace ... is not a DNS label` or a UID error | `KIMERA_MANAGED_NAMESPACES` and `KIMERA_CLUSTER_UID` | Use `name=uid` pairs. Read each UID from the live namespace. |
| Two operator pods run at once | `kubectl -n kimera-system get lease kimera-controller-leader` | The holder identity names the active pod. The other pod is idle by design. |
| Pod fails with an image pull error | The `image` field of the Deployment | The manifest holds the placeholder `VERSION`. Use the release `install.yaml`, which substitutes the tag. |
| A request is denied by an admission policy | The policy names in `controller/config/admission/` | Read the denial message. The policies guard run deletion, run finalizers, lock objects, the operation registry, runner admission and recovery attestation. |
| Local kind only: kube-proxy fails with `too many open files` | Several kind clusters on one host | Raise `fs.inotify.max_user_instances` in the Docker VM. |

## Remove everything

Delete in this order. Stop at any step that leaves an object behind and inspect it.

```bash illustrative
kubectl get validationruns,validationrecipes,validationapprovals,approvalnonces,emergencycontrols,targetquarantines,runrecoveryrecords,operationoutputs,remediationplans,evidencebundles,providerbindings -A
kubectl delete -f install.yaml
kubectl -n kimera-system delete configmap kimera-trust-bundle
kubectl delete namespace kimera-system
```

`kubectl delete -f install.yaml` removes the CRDs together with every custom resource of those types. Delete the custom resources first when you need their content. Then check for leftovers:

```bash illustrative
kubectl get crd | grep kimera.dev
kubectl get clusterrole,clusterrolebinding | grep kimera
kubectl get validatingadmissionpolicy,validatingadmissionpolicybinding | grep kimera
kubectl -n unguard get serviceaccount,rolebinding,networkpolicy | grep kimera
```

Each command must print nothing. Use `kimera revert` to undo changes from the Python tool: see [Operations](/kimera/how-to/operations/).
