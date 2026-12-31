# Operator reconcilers for plans and runners

Status: experimental and unreleased. The plan reconciler and `planresume` have no caller outside
their own packages. The `sandbox` package is imported by `runexec`, which the operator binary imports.

## Context

A RemediationPlan moves through approval, execution, verification and completion. Each reconcile
performs at most one durable step, and progress is recorded in status. The packages are:

- `controller/internal/planreconcile`: the approval gate, the phase table, the verdict and the reconciler.
- `controller/internal/planresume`: the persisted plan graph and the resume rules.
- `controller/internal/sandbox`: the execution profile a runner accepts.
- `controller/internal/egress`: the egress destinations a runner may reach and the policy built from them.
- `controller/internal/runexec`: builds the runner Job from a sandbox profile.

## Plan approval gate

`PlanApprovalGate.Authorize` runs four steps in order. A failure returns before the next step runs.

1. Receipt present. An empty receipt returns `ErrApprovalMissing`.
2. `Verifier.Verify` checks the receipt against the facts from `FactsForPlan`. Any denial wraps
   `ErrApprovalInvalid`.
3. Quarantine check. `QuarantineChecker.Blocks` returns `ErrTargetQuarantined` on an overlapping
   active quarantine.
4. `TargetLocker.Acquire` takes the lock set from `runcontrol.TargetLockSet`, with the plan UID as
   holder. A refusal returns `ErrTargetLocked`. On an acquire error, the gate calls `Release` on the
   same set.

`FactsForPlan` binds the receipt to the cluster UID, the managed namespace UIDs, the target workload
UIDs, the recipe digest and `spec.proposalDigest`. A target namespace without a managed identity is
an error.

`approval.Verifier.Verify` performs no writes. It reads one nonce state by hash. The plan gate
creates no `ApprovalNonce` record, so a quarantine or lock refusal writes nothing.
The run reconciler differs. It creates the nonce (`runreconcile/approval.go:133`) before it takes
the target lock (`runreconcile/preparing_phases.go:130`). A lock refusal on the run path therefore
consumes the receipt.

In `awaitApproval`, a plan without `spec.approvalRef` returns with no requeue and no write. A
quarantine or lock refusal requeues after the recheck interval. Any other gate error returns to
controller-runtime.

## Operation ID and step state

The operation ID is the plan UID. It keys the before-baseline in `BaselineStore`, the `Applier.Apply`
and `Applier.Revert` calls, and the lock holder. `Applier` calls are idempotent by operation ID, so a
crash between `Apply` and the status write repeats `Apply` safely.

Each durable step writes one status condition, found by condition type:

| Condition | Written when |
|---|---|
| `BaselineRecorded` | The before-baseline is saved. |
| `ChangeApplied` | `Apply` returns. Status is `False` on failure. |
| `ChangeReverted` | `Revert` returns. Status is `False` on failure. |
| `RevertVerified` | The post-revert observation is compared with the baseline. |
| `LockReleased` | The target lock set is released. |

`EvaluatePlanTransition` is a pure phase table with no I/O. `Completed` sets the outcome to
`Succeeded` when the remediation result is `Verified`, and to `Failed` otherwise. Entering `Completed`
or `ManualRecoveryRequired` releases the lock once.

`Verdict` maps the before and after observations to a remediation result:

- `Regressed`: a required baseline is healthy before and unhealthy after.
- `Inconclusive`: a required baseline is missing from either observation.
- `NeedsReview`: a baseline is unhealthy without a regression.
- `Ineffective`: the finding remains after the change.
- `Verified`: otherwise.

After `ChangeApplied` succeeds, the reconciler waits until the applied time plus
`spec.stabilizationSeconds`. A failed change skips the wait.

## Requeue behaviour

- A step that writes a condition or a phase requeues after 1 ns. The code marks `Result.Requeue` as
  deprecated, so the reconciler uses `RequeueAfter`.
- A quarantine or lock refusal, an inconclusive verdict and a pending revert check requeue after
  `Reconciler.Recheck`. The default is 30 s.
- The stabilization wait requeues after the remaining time.
- A plan with a deletion timestamp or `spec.suspend` set returns with no requeue and no write.
- A plan in `Completed` or `ManualRecoveryRequired` writes nothing once `LockReleased` is set.

## Interrupted plan restart

`planresume.Resume` returns at most one step for a run ID. It reads only persisted operation
receipts:

- Steps in state applied or cleanup-verified are skipped.
- The first step with no receipt is returned.
- A failed step routes to the first pending step whose operation type equals its `RecoveryType`. A
  failed step with no `RecoveryType` returns no step.
- A recorded state outside the completed and failed states returns `ErrIndeterminate`. The step is
  never replayed.

`planresume.Build` derives the ordered graph from the bound invocations and the recipe digest.
`InvalidatesApproval` returns true when the recipe digest, the step count, an invocation digest or a
plan-step digest changes.

`planreconcile` does not import `planresume`. The plan reconciler restarts from its status conditions.

## Sandbox profile

`sandbox.Profile` is the only execution description a runner Job accepts. Its fields are `Class`
(`typed-api` or `fixed-probe`), `Entrypoint` (a name in the closed table `probe` or `kimera-probe`),
`WritablePaths` (absolute, not `/`), `TimeoutSeconds` (positive) and `NeedsToken`.

`Profile.Validate` rejects an entrypoint on `typed-api`, an entrypoint outside the table on
`fixed-probe`, and an unknown class.

## Runner Job

`runexec.JobMachine.BuildJob` builds the Job. `JobSpec` has no command field. The container command
is `Profile.Argv()`, so a caller cannot supply one.

The Job sets these fields:

- `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true` and `capabilities.drop: [ALL]` on
  the runner container.
- `runAsNonRoot: true` and seccomp `RuntimeDefault` on the pod.
- `restartPolicy: Never`.
- `automountServiceAccountToken` set to `Profile.NeedsToken`.
- The name `job-<8 characters of run UID>-<8 characters of operation ID>`.

`validateJobSpec` runs first and rejects an image not pinned by a sha256 digest, a run UID or
operation ID that is not UUID-shaped, a secret environment reference, a secret or hostPath volume, a
projected secret source, a mount path outside `Profile.WritablePaths`, and a missing CPU or memory
request or limit.

## Not handled

`spec.cancel` is not read by `planreconcile`, `planresume` or `sandbox`. The plan reconciler acts on a
deletion timestamp and `spec.suspend` only.
