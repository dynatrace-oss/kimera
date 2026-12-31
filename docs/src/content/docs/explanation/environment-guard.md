---
title: Environment guard
description: The experimental guarded-execution boundary for exact environments, signed approval, budgets and verified cleanup.
audience: Operators and reviewers evaluating the integration-tree guarded mutation boundary
prerequisites:
  - Authorized use and Safety model
  - Awareness that this surface is absent from the published PyPI package
risk: None for this page; guarded execution itself is a high-risk mutation path and every runbook procedure names its own risk
expected_result: The reader can distinguish guarded execution, legacy unguarded execution and the planned operator control plane
cleanup: No cleanup applies to this concept page; operational cleanup belongs to Operations
---

The environment guard is an experimental Python execution boundary in this integration tree. It is not in the published PyPI 0.4.6 wheel. Without an explicit profile, legacy unguarded behavior remains unchanged.

## Exact authorization boundary

A guarded run starts only from an operator-supplied environment profile. The profile binds the exact cluster UID, namespace name and UID, credential source, caller identity predicates, mutation families, object budget, deadlines, Dynatrace tenant identity, entity freshness bound, owner-only local state directory and measurement matrix. Kubernetes has no cluster UID object; the implementation uses the UID of the `kube-system` namespace as the cluster identity value.

The loader rejects unknown fields, wildcard identity predicates, credential values, ambiguous credential selection, malformed approval keys and invalid measurement definitions before API access. There is no default profile discovery. MCP tool arguments cannot select the profile, credentials, cluster, namespace, caller or mutation family.

## Signed approval is necessary only when configured

A profile can require a compact Ed25519 JSON Web Signature before a run opens. Verification binds the artifact to the exact profile bytes, live Kubernetes caller, approved mutation families, operation ceiling, validity window and an unconsumed nonce. Approval never substitutes for Kubernetes RBAC, local mutation policy, environment identity or any other guard precondition.

Kimera supplies no signing service and no built-in trusted key. Artifact issuance is an operator-controlled external procedure. A planned approval service appears in architecture diagrams only as future work.

## Durable run state and budget

A ConfigMap lock in the authorized namespace serializes a run across processes. It records phase, run identity, profile digest, active-operation state and deadline. It deliberately excludes artifact payload, key material, caller identity, tokens, object specifications and baseline content.

Every experiment object side effect receives a typed journal intent before the Kubernetes write. Composite operations reserve object budget before the first write. Recovery writes are linked to the operations they reverse. Local journal, baseline and approval state live under the profile-selected owner-only state directory, not the process working directory.

## Cleanup is a verified state, not a best-effort delete

Cleanup restores typed in-place mutations and deletes only same-run objects whose identity still matches. Verification compares object identity, typed desired state, controller convergence, measurement outcomes, residual labels and pending operations against the baseline. The environment lock is removed only after verification passes and absence is confirmed.

External drift blocks closure rather than being silently corrected. Missing or inconsistent local state blocks automatic recovery and moves the operator to the documented manual-recovery boundary.

## Residual limits

The guard does not authenticate MCP callers, replace Kubernetes RBAC, prove application health, provide online artifact revocation or clean up autonomously after process death. Consumed nonces are local authoritative state. Loss or inconsistent copying of that state leaves a bounded replay residual for an artifact inside its validity window.

The future Go operator is the planned side-effect authority. The Python guard is not that authority, and no operator reconciler exists in this integration tree. The detailed operational contract is in the [environment guard runbook](https://github.com/dynatrace-oss/kimera/blob/main/docs/security/environment-guard-runbook.md); the threat trade-offs are in the [Threat model](/kimera/explanation/threat-model/).
