---
title: Admission controls
description: "Validate admission control with server-side dry-run and choose the related admission-control techniques."
audience: "Operators validating Kyverno, Gatekeeper or Pod Security Admission in an authorized namespace"
prerequisites:
  - "Kimera installed"
  - "Authorization for the target cluster and namespace"
  - "RBAC permission to submit server-side dry-run pod requests"
risk: "Medium for validation; related mutating techniques can be high or critical in a lab"
expected_result: "Admission checks report pass, fail or error without persisting test pods"
cleanup: "No persisted validation resources are created; revert any separately executed mutating technique as its reference states"
---

Kimera validates the admission chain as a whole. It submits seven insecure pod specifications — privileged container, hostPID, hostNetwork, run-as-root, missing resource limits, SYS_ADMIN capability, allowPrivilegeEscalation — that a hardened cluster should reject, whether enforcement comes from Pod Security Admission, Kyverno, OPA Gatekeeper or a custom webhook. The validator detects which controllers appear to be installed, but a pass or fail reflects the combined admission chain; it does not attribute the outcome to a specific controller.

| Field | Required value for the validation example |
|---|---|
| Target scope | One authorized namespace substituted for `target-namespace` |
| Approval | Written operator authorization for server-side dry-run admission traffic |
| Operation budget | The fixed admission test set; no object is persisted |
| Expected resources | No persisted validation resources |
| Rollback | None for validation; any separately executed technique uses the rollback path in Operations or its owning procedure |
| Cleanup verification | No test pod object exists because server-side dry-run persists nothing |

:::caution
`kimera validate-control` submits resources to the target cluster and the techniques below change cluster state. Run them only against a cluster you own or are authorized to test. See [authorized use](/kimera/explanation/authorized-use/).
:::

## Validate admission policies

`kimera validate-control --type admission` submits each test resource with server-side dry-run (`dry_run="All"`), so the API server runs it through admission processing without persisting it. Which webhooks inspect a dry-run request depends on the cluster: webhooks whose rules do not match the request, or whose `sideEffects` declaration does not permit dry-run invocation, are not called. A resource that the API server admits when it should have been rejected is reported as a failure.

```bash illustrative
kimera -n target-namespace validate-control --type admission
```

Each check reports `pass`, `fail`, or `error`, and the command exits 0 whatever the verdicts. The [defense validation](/kimera/explanation/defense-validation/) page explains how to read them.

## Related techniques

Several techniques probe or evade admission control. Run them through the MCP `attempt_technique` tool or `kimera technique run`:

- `R9` — detect which admission controllers are present.
- `DE2` — disable Pod Security Admission by relabelling a namespace.
- `DE3` — bypass a Kyverno policy through a PolicyException.
- `S6` — OPA Gatekeeper sync-race window (CVE-2021-43979).
- `S7` — Kyverno SSRF and policy bypass (CVE-2024-48921).

The [technique catalog](/kimera/reference/techniques/) lists each one with its ATT&CK mapping.
