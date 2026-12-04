---
title: Admission controls
description: This guide covers admission controls.
---

Kimera tests three kinds of admission control: Kyverno, OPA Gatekeeper, and the built-in Pod Security Admission. The tests submit resources the policies should reject and check whether they are rejected.

:::caution
`kimera validate-control` submits resources to the target cluster and the techniques below change cluster state. Run them only against a cluster you own or are authorized to test. See [authorized use](/kimera/authorized-use/).
:::

## Validate admission policies

`kimera validate-control --type admission` submits each test resource with server-side dry-run, so it passes through every admission webhook without being persisted. A policy that admits a resource it should reject is reported as a failure.

```bash
kimera -n target-namespace validate-control --type admission
```

Each check reports `pass`, `fail`, or `error`, and the command exits 0 whatever the verdicts. The [defense validation](/kimera/concepts/defense-validation/) page explains how to read them.

## Related techniques

Several techniques probe or evade admission control. Run them through the MCP `attempt_technique` tool or `kimera technique run`:

- `R9` — detect which admission controllers are present.
- `DE2` — disable Pod Security Admission by relabelling a namespace.
- `DE3` — bypass a Kyverno policy through a PolicyException.
- `S6` — OPA Gatekeeper sync-race window (CVE-2021-43979).
- `S7` — Kyverno SSRF and policy bypass (CVE-2024-48921).

The [technique catalog](/kimera/reference/techniques/) lists each one with its ATT&CK mapping.
