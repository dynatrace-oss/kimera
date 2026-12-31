---
title: Authorized lab validation
description: Run one explicitly scoped mutating validation in a disposable authorized lab and verify cleanup.
audience: Operators with explicit written authorization for a disposable lab cluster
prerequisites:
  - Written authorization naming the cluster, namespace, workload, time window and operator
  - A disposable kind or equivalent lab cluster with no production workloads
  - A demonstration Deployment named demo in namespace kimera-lab
  - Kimera installed and configured for the lab kubeconfig
risk: Critical; the example patches one Deployment into a privileged hostPID configuration and rolls it back afterward
expected_result: One Deployment mutation is previewed, applied, observed and reverted, with cleanup verified
cleanup: Run kimera -n kimera-lab revert, verify the privileged fields are absent, then delete the lab namespace or kind cluster
---

:::danger
This page is not a production runbook. The example weakens one workload on purpose. It is valid only inside the authorized scope named below. Do not substitute a production, shared or third-party cluster.
:::

## Validation boundary

| Field | Bounded value |
|---|---|
| Target scope | Cluster `kind-kimera-test`, namespace `kimera-lab`, Deployment `demo`, first container only |
| Approval | Written operator authorization for one run; the integration-tree environment guard can additionally require a signed artifact |
| Operation budget | One Deployment patch operation and one matching recovery operation |
| Expected resources | No new Deployment; the existing `demo` Deployment is patched and rolled back |
| Rollback | `kimera -n kimera-lab revert` |
| Cleanup verification | `privileged`, `allowPrivilegeEscalation`, added capabilities and `hostPID` are absent or restored to their prior values |

The published PyPI package does not enforce the approval or operation budget. In that package, approval remains an operator-control outside Kimera. The integration tree contains an experimental environment guard that can enforce an approved profile and signed artifact; it is unreleased and requires the operator-specific setup in the [environment guard runbook](https://github.com/dynatrace-oss/kimera/blob/main/docs/security/environment-guard-runbook.md).

## 1. Create the lab scope

```bash illustrative
kind create cluster --name kimera-test
kubectl create namespace kimera-lab
kubectl -n kimera-lab create deployment demo --image=nginx
```

These setup commands create local lab resources. They are not part of the Kimera mutation budget.

## 2. Preview the patch

```bash illustrative
kimera --dry-run -n kimera-lab exploit privileged-containers \
  --service demo \
  --mode vulnerable
```

The global dry run previews the write and records nothing. Read the resolved target and confirm that it is exactly `demo` in `kimera-lab` before continuing.

## 3. Apply one scoped mutation

```bash illustrative
kimera -n kimera-lab exploit privileged-containers \
  --service demo \
  --mode vulnerable
```

The patch sets `securityContext.privileged: true` and `allowPrivilegeEscalation: true` on the first container, adds `SYS_ADMIN`, `NET_ADMIN` and `DAC_OVERRIDE` there, and sets `hostPID: true` on the pod spec. The operation budget for this run is this one Deployment patch.

A guarded integration-tree run selects the profile and artifact only through operator-controlled configuration:

```bash illustrative
export KIMERA_ENVIRONMENT_PROFILE=/secure/kimera-lab-profile.yaml
export KIMERA_APPROVAL=/secure/kimera-lab-approval.jws
```

Those paths are placeholders, not runnable defaults. Kimera supplies no signing command and discovers no default profile or artifact.

## 4. Observe the vulnerable state

```bash illustrative
kubectl -n kimera-lab get deployment demo -o jsonpath='{.spec.template.spec.hostPID}{"\n"}{.spec.template.spec.containers[0].securityContext}{"\n"}'
```

The expected observation is `hostPID` set to `true` and a security context containing the privileged fields listed above. This observation proves the patch state, not that a host escape succeeded.

## 5. Revert

```bash illustrative
kimera -n kimera-lab revert
```

Unguarded revert uses the operation journal in the working directory. Guarded revert uses the guarded journal and verifies recovery before closing the run. MCP technique execution is not recorded in the legacy journal, so this procedure deliberately uses the CLI exploit path.

## 6. Verify cleanup

```bash illustrative
kubectl -n kimera-lab get deployment demo -o jsonpath='{.spec.template.spec.hostPID}{"\n"}{.spec.template.spec.containers[0].securityContext}{"\n"}'
kubectl -n kimera-lab get pods
```

The expected end state is the original Deployment configuration with no remaining privileged patch and all replacement Pods converged. After verification, delete the disposable scope:

```bash illustrative
kubectl delete namespace kimera-lab
kind delete cluster --name kimera-test
```

If the Deployment does not return to its original state, stop further mutation and follow [Operations](/kimera/how-to/operations/) before deleting evidence.
