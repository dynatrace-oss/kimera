---
title: Operations
description: Revert recorded changes, recover guarded runs, complete manual recovery and verify cleanup.
audience: Operators responsible for cleanup and recovery after authorized Kimera execution
prerequisites:
  - Authorization for the affected cluster and namespace
  - The working directory or state directory used for the original run
  - The unchanged environment profile for guarded recovery
risk: High; recovery changes Deployments, NetworkPolicy, RBAC objects, Namespace labels or run locks
expected_result: Recorded mutations are reversed or the run remains blocked with exact residue for manual resolution
cleanup: Verify object state, residual Kimera labels, pending operations and lock absence before deleting the lab or evidence
---

Operations divides into legacy unguarded recovery and the experimental guarded recovery contract. The correct path is determined by how the original mutation ran.

:::caution
The recovery commands on this page change cluster state. Run them only within the authorization scope in [authorized use](/kimera/explanation/authorized-use/). `kimera technique run` and MCP `attempt_technique` leave no legacy journal record, so their recovery is manual.
:::

| Original execution | Recovery path |
|---|---|
| Published-package CLI mutation without an environment profile | Legacy `kimera revert` or explicit rollback |
| Integration-tree CLI mutation with `--environment-profile` | Guarded `kimera revert` |
| Guarded run with missing or inconsistent local state | Manual recovery, then `kimera complete-manual-recovery` |
| MCP `attempt_technique` or `kimera technique run` | No legacy journal coverage; inspect and restore objects independently |

## Legacy unguarded revert

Run the command from the same working directory used for the original mutation because the legacy journal is `.kimera-state.json` in that directory:

```bash illustrative
kimera -n target-namespace revert
```

The command reconciles recorded operations, rolls back exploit-specific Deployment patches, and deletes Kimera-labelled NetworkPolicy resources for recorded applies. A resource with the Kimera label from an earlier run can also match that deletion path, so inspect ownership before relying on it.

Preview the recovery writes first:

```bash illustrative
kimera --dry-run -n target-namespace revert
```

A dry run performs no cluster write and creates no new operation or cleanup record. The revert path still reconciles pre-existing dangling journal entries by observation before previewing, which can update the legacy journal file. A zero exit status is not independent proof that application state is correct. Verify the object state afterward.

## Deployment rollback

`rollback` and `rollback-original` act on Deployment revisions directly:

```bash illustrative
kimera -n target-namespace rollback demo --revision 2
kimera -n target-namespace rollback-original
```

Use these only when revision rollback is the intended recovery semantics. They do not prove that the application is healthy, and they do not clean up NetworkPolicy or RBAC objects.

## Normal guarded revert

Guarded recovery is experimental in this integration tree and absent from the published PyPI package. It requires the same machine, unchanged profile bytes and complete local state directory:

```bash illustrative
kimera -n authorized-namespace \
  --environment-profile /secure/environment-profile.yaml \
  revert
```

Guarded recovery verifies credential selection, exact environment identity, caller identity, creator continuity and recovery permissions. It restores typed mutations and deletes same-run objects in reverse journal order, then scans for residual same-run objects. It compares the semantic baseline and measurements, then deletes the run lock only after verification passes.

The command is run-scoped. It rejects an exploit-type argument because partial recovery would not prove the run boundary.

## Recovery-required state

A run can remain `recovery-required` after incomplete cleanup, an uncertain write, deadline expiry, missing local state, external drift, object replacement, a controller timeout or an unknown measurement. That state blocks later experiment mutations but leaves same-run recovery available.

Repeat guarded revert with the unchanged profile after resolving the reported cause outside Kimera. Kimera does not adopt, delete or overwrite an unowned or externally changed object. Null identity components in a recovery report mean the record does not prove those components; they do not mean the object is absent.

## Manual recovery

Manual recovery is required when authoritative local state is unavailable or incomplete. The operator preserves the lock, independently establishes run ownership, removes only proven run-owned objects, restores typed fields, repeats measurements and compares them with pre-run evidence.

After independent cleanup, close the run explicitly:

```bash illustrative
kimera -n authorized-namespace \
  --environment-profile /secure/environment-profile.yaml \
  complete-manual-recovery \
  --acknowledge-missing-object-accounting
```

The acknowledgement states that automatic object accounting was unavailable. The command does not rerun the full baseline, convergence or measurement comparison. It inventories the namespace, refuses closure while same-run labelled residue remains, then deletes the lock and confirms its absence; local-state consistency is reported but is not a blocking condition in this completion path. The supported recovery path does not permit direct lock deletion.

## Cleanup verification checklist

Before treating a run as closed, verify the relevant evidence:

- Expected Deployments have their original revision state and have converged.
- Kimera-created objects are absent, and no same-name replacement has a different UID.
- Kimera-labelled residue is absent unless an owning operator deliberately retains it.
- Namespace labels and RBAC objects match the pre-run state.
- Guarded recovery reports no pending operations, unknown measurements or failed checks.
- The run lock is absent only after guarded verification or manual-recovery completion.
- Application health is independently verified; lock absence is not proof of business-state correctness.

The authoritative operational detail is the [environment guard runbook](https://github.com/dynatrace-oss/kimera/blob/main/docs/security/environment-guard-runbook.md). The threat trade-offs are in the [Threat model](/kimera/explanation/threat-model/).
