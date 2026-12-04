---
title: First assessment
description: This page covers the first assessment.
---

A first pass over a namespace is read-only: scan the workloads, map the attack surface, then test a control.

## Assess workloads

`kimera assess` scans every deployment in the namespace against the CIS Kubernetes Benchmark checks in `src/kimera/config/checks/workload.yaml`. Each finding carries a severity, an ATT&CK mapping, a CIS control, and remediation text.

```bash
kimera -n target-namespace assess
kimera -n target-namespace assess --json   # machine-readable report on stdout
```

## Map the attack surface

From an agent, `enumerate_attack_surface` lists deployments, services, service accounts, network policies, secrets metadata, and RBAC bindings in the namespace. The closest CLI command is `kimera status`, which prints namespace, deployment and security state.

## Test a control

`kimera validate-control` checks whether a defense actually blocks an attack. Admission tests submit resources with server-side dry-run, network-policy tests create a short-lived probe pod in the namespace, and RBAC analysis reads bindings and role rules.

```bash
kimera -n target-namespace validate-control --type all
```

Each check reports `pass`, `fail`, `error`, or `skipped`, and the command exits 0 whatever the verdicts. The [defense validation](/kimera/concepts/defense-validation/) page explains how to read the verdicts and what each method writes to the cluster.

:::caution
`kimera validate-control` creates short-lived probe pods and submits dry-run resources in the target namespace. Run it only against a cluster you own or are authorized to test. See [authorized use](/kimera/authorized-use/).
:::
