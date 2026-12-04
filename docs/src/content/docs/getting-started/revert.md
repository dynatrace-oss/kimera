---
title: Revert
description: This page covers reverting changes.
---

Kimera records every change it makes to a cluster in an operation journal, so one command can undo them.

## The operation journal

When a command modifies the cluster — applying a vulnerability, applying a generated policy — Kimera appends an entry to `.kimera-state.json` in the working directory. Each entry names the action, the exploit type, the target workload, and the namespace. A dry run records nothing.

## Undo recorded changes

`kimera revert` reads the journal and reverses the recorded operations for the `-n` namespace: rolling a patched deployment back to its previous revision, deleting toolkit-labeled resources, or calling an exploit's own revert. Once done, it deletes the whole journal file, which includes any entries for other namespaces. MCP `attempt_technique` and `kimera technique run` are never recorded, so revert cannot undo their effects; the [safety model](/kimera/concepts/safety-model/) lists what the journal does and does not cover.

```bash
kimera -n target-namespace revert
```

Pass an exploit type to revert that one alone:

```bash
kimera -n target-namespace revert privileged-containers
```

## Rollback by revision

`kimera rollback` and `kimera rollback-original` operate on deployment revisions directly, independent of the journal. Rollback returns a deployment to its previous revision, or to the one named with `--revision`; rollback-original returns every targeted deployment to revision 1.

:::caution
`kimera revert`, `kimera rollback`, and `kimera rollback-original` change deployment state in the target namespace. Run them only against a cluster you own or are authorized to test. See [authorized use](/kimera/authorized-use/).
:::
