---
title: First assessment
description: "Run a first namespace assessment, map the attack surface and validate controls while reading verdicts correctly."
audience: "New users performing their first authorized namespace assessment"
prerequisites:
  - "Kimera installed"
  - "Access to an authorized namespace"
  - "Completion of Getting Started or equivalent installation steps"
risk: "Medium; assessment and enumeration are read-only, while network-policy validation creates a short-lived probe pod"
expected_result: "The user obtains workload findings, an attack-surface inventory and control verdicts without treating errors as passes"
cleanup: "No persistent resources are expected; verify any failed probe pod is absent"
---

A first pass over a namespace starts read-only: scan the workloads and map the attack surface. Control validation is a separate step because network-policy validation creates a short-lived probe pod.

## Assess workloads

`kimera assess` scans every deployment in the namespace against the CIS Kubernetes Benchmark checks in `src/kimera/config/checks/workload.yaml`. Each finding carries a severity, an ATT&CK mapping, a CIS control, and remediation text.

```bash illustrative
kimera -n target-namespace assess
kimera -n target-namespace assess --json   # machine-readable report on stdout
```

## Map the attack surface

From an agent, `enumerate_attack_surface` lists deployments, services, service accounts, network policies, secrets metadata, and RBAC bindings in the namespace. The closest CLI command is `kimera status`, which prints namespace, deployment and security state.

## Test a control

`kimera validate-control` checks whether a defense actually blocks an attack. Admission tests submit resources with server-side dry-run, network-policy tests create a short-lived probe pod in the namespace, and RBAC analysis reads bindings and role rules.

```bash illustrative
kimera -n target-namespace validate-control --type all
```

Each check reports `pass`, `fail`, `error`, or `skipped`, and the command exits 0 whatever the verdicts. The [defense validation](/kimera/explanation/defense-validation/) page explains how to read the verdicts and what each method writes to the cluster.

The unguarded network-policy path uses the fixed pod name `kimera-netpol-probe` and deletes a pre-existing pod with that name before creating its own. After the run, no probe pod should remain:

```bash illustrative
kubectl -n target-namespace get pods -l app.kubernetes.io/component=netpol-probe
```

:::caution
`kimera validate-control` creates a short-lived probe pod and submits dry-run resources in the target namespace. Run it only against a cluster you own or are authorized to test, and only after accounting for any pre-existing `kimera-netpol-probe` pod. See [authorized use](/kimera/explanation/authorized-use/).
:::
