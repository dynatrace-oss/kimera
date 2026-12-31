---
title: Remediation
description: Generate, review, apply and revert Kimera NetworkPolicy remediation.
audience: Operators remediating validated findings in an authorized namespace
prerequisites:
  - Authorization for the target cluster and namespace
  - Kimera installed with the llm extra or the all extra
  - A reachable model backend or an existing reviewed remediation manifest
  - kubectl access matching the Kimera credentials
risk: High when applied; generated NetworkPolicy resources change traffic rules in the target namespace
expected_result: A reviewed remediation manifest, followed optionally by applied Kimera-labelled NetworkPolicy resources and a verified rollback
cleanup: Run kimera -n <namespace> revert for journal-recorded applies, or delete Kimera-labelled NetworkPolicy resources after confirming ownership
---

Remediation generation is not autonomous repair. The model proposes YAML, deterministic scope checks reduce or correct parts of it, and the operator reviews the manifest before any write. [Remediation scope](/kimera/explanation/remediation-scope/) defines the exact targeting rules and trade-offs.

:::caution
`kimera apply`, `generate --apply`, `exploit` and `validate-control` change or probe the cluster. Use them only within the authorization scope in [authorized use](/kimera/explanation/authorized-use/).
:::

## Mutation boundary

| Field | Required value for the example |
|---|---|
| Target scope | One authorized namespace substituted for `target-namespace` |
| Approval | Written operator authorization for NetworkPolicy creation in that namespace |
| Operation budget | Only the reviewed NetworkPolicy resources in `reviewed-remediations.yaml`; no unreviewed document |
| Expected resources | NetworkPolicy objects labelled `app.kubernetes.io/managed-by: kimera` |
| Rollback | `kimera -n target-namespace revert` after ownership inspection |
| Cleanup verification | No unintended Kimera-labelled NetworkPolicy remains and required traffic still passes |

The published package does not enforce the approval or budget. They are operator controls outside the tool.

## 1. Generate without applying

```bash illustrative
kimera -n target-namespace generate \
  --type missing-network-policies \
  --output reviewed-remediations.yaml
```

The command writes `reviewed-remediations.yaml` and applies nothing. Generation can use cluster context and, when requested, provider evidence. Treat model output as untrusted input until reviewed.

For a targeted scope tied to one exploit run, feed the findings document back:

```bash illustrative
kimera -n target-namespace exploit missing-network-policies --json > findings.json
kimera -n target-namespace generate \
  --from-findings findings.json \
  --output reviewed-remediations.yaml
```

The exploit command is mutating and belongs only in an authorized lab. A read-only alternative is to write the namespace-scoped manifest without findings and review it before use.

## 2. Review the manifest

Check these properties before applying any document:

- Every resource kind is `NetworkPolicy`; the applier skips other kinds.
- Pod selectors match the intended workload or namespace scope.
- Required ingress and egress declared in `network_topology` remain open.
- External destinations use the intended CIDR, exception, port and protocol values.
- The expected resources are named, and no unrelated resource is changed.

## 3. Preview the write

```bash illustrative
kimera --dry-run -n target-namespace apply reviewed-remediations.yaml
```

The global dry run previews the write and records nothing in the operation journal.

## 4. Apply after authorization

```bash illustrative
kimera -n target-namespace apply reviewed-remediations.yaml
```

The applier adds `app.kubernetes.io/managed-by: kimera` to NetworkPolicy resources it creates. Unguarded applies are recorded in the legacy operation journal. In this integration tree, an explicit environment profile can route the write through the experimental environment guard; that capability is not in the published PyPI package.

## 5. Validate the effect

```bash illustrative
kimera -n target-namespace validate-control --type network-policy --json
```

Read `error` as untested, not as a passing control. The command exits 0 even when checks fail. `--json` prints one JSON object per control report interleaved with operational log lines on stdout; it is not one machine-clean JSON document.

## 6. Revert and verify cleanup

```bash illustrative
kimera -n target-namespace revert
kubectl -n target-namespace get networkpolicy -l app.kubernetes.io/managed-by=kimera
```

`kimera revert` deletes NetworkPolicy resources carrying the Kimera label in the namespace. That includes Kimera-labelled policies from earlier runs, so confirm ownership before relying on it. Guarded runs use the recovery contract described in [Operations](/kimera/how-to/operations/).
