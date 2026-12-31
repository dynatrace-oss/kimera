# Operator recovery runbook

This runbook covers ValidationRun deletion, manual recovery, break-glass recovery and target quarantine. Use it only in an authorized test cluster.

## Safety rules

- Do not delete target-lock leases as a cleanup shortcut.
- Do not remove the ValidationRun finalizer as a cleanup shortcut.
- Lock absence is not proof of cleanup.
- Finalizer absence is not proof of cleanup.
- Do not delete RunRecoveryRecord objects. Keep them as audit evidence.
- Do not delete TargetQuarantine objects before manual verification.

## Deletion behavior

Every reconciled run carries the finalizer `validation.kimera.dev/run-cleanup`. Deleting the run object requests deletion. It does not skip cleanup.

The controller then does one of these actions:

- Continues cleanup and removes the finalizer after verification.
- Enters `ManualRecoveryRequired` when cleanup cannot prove absence.
- Removes the finalizer immediately for a run already completed with verified cleanup.
- Removes no finalizer while required evidence is not durable.

A missing run object means deletion completed. It does not mean that mutation succeeded.

## Inventory commands

List active and stuck runs:

```bash
kubectl get validationruns -n kimera-system
kubectl get validationruns -n kimera-system \
  -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.status.phase}{"\n"}{end}'
```

Inspect one run:

```bash
kubectl get validationrun <run-name> -n kimera-system -o yaml
```

List machine evidence:

```bash
kubectl get targetquarantines
kubectl get runrecoveryrecords
kubectl get leases -A -l kimera.dev/run-id=<run-uid>
kubectl get validationrun <run-name> -n kimera-system \
  -o jsonpath='{.status.conditions}'
kubectl get validationrun <run-name> -n kimera-system \
  -o jsonpath='{.status.receipts}'
```

## ManualRecoveryRequired meaning

`ManualRecoveryRequired` means the machine cannot prove that the run footprint is absent. It is not a failed mutation result. It is a stop state for cleanup authority.

Read the `CleanupVerified` condition first. Its reason identifies the machine-owned failure class. Read operation receipts next. Receipts identify recorded operations and their durable states. Do not infer object identity from object names alone.

The controller keeps or re-acquires the target guards needed for recovery. It assures TargetQuarantine objects before releasing those guards. Quarantine blocks later mutation runs for the same exact target.

## Manual recovery procedure

1. Capture the run status, receipts, events and quarantine objects.
2. Inspect the declared target namespaces and workloads.
3. Remove only objects proved to belong to the run or proved to be unsafe foreign replacements.
4. Preserve evidence before deletion. Use object UID, kind, namespace, name and retrieval time.
5. Do not edit run status, receipts, finalizers or machine conditions.
6. Leave quarantine objects in place.

The controller retries recovery on its configured interval. It re-acquires the guard set and resumes cleanup. A resumed run can complete only with outcome `CleanupFailed`. It can never complete with `Succeeded` after entering manual recovery.

If cleanup verifies, the controller lifts only quarantine objects owned by the same run UID. It then releases locks and semaphore slots and removes the finalizer.

## Break-glass recovery

Use break-glass only when all these facts are true:

- Manual recovery is complete.
- The run is deletion-pending.
- The run is in `ManualRecoveryRequired`.
- Normal recovery cannot make progress.
- You accept that residual evidence and quarantine are the surviving control.

Break-glass is not a cleanup shortcut. It never writes a successful outcome.

Get the exact run identity:

```bash
kubectl get validationrun <run-name> -n kimera-system \
  -o jsonpath='{.metadata.name}{" "}{.metadata.uid}{" "}{.metadata.namespace}{"\n"}'
```

Create a RunRecoveryRecord. Replace every angle-bracket value. `spec.actor` must equal your authenticated Kubernetes username exactly.

```bash
kubectl apply -f - <<'EOF'
apiVersion: validation.kimera.dev/v1alpha1
kind: RunRecoveryRecord
metadata:
  name: rr-<run-uid>
spec:
  runRef:
    name: <run-name>
    uid: <run-uid>
    namespace: kimera-system
  actor: <authenticated-username>
  reason: <why break-glass is necessary>
  recoverySteps:
    - <manual recovery step already completed>
EOF
```

Admission rejects the record when `actor` does not equal the creator username. The API server also rejects spec edits. Delete and recreate the record only when it has not been processed; prefer keeping the original evidence.

Watch controller processing:

```bash
kubectl get runrecoveryrecord rr-<run-uid> -o yaml
```

A valid record moves through these states:

1. `Pending` or empty status before first processing.
2. `Recorded` after residual evidence is written and read back.
3. `FinalizerRemoved` after quarantine assurance, residual guard sweep and finalizer removal.

`status.residuals` can be empty. An empty written array means the controller found no residual receipt evidence. A missing field means no persistence proof.

A `Refused` record contains `status.refusalReason`. The controller refuses wrong names, wrong UIDs, missing deletion timestamps and wrong phases. It also refuses when the run leaves manual recovery before the removal sequence finishes.

After `FinalizerRemoved`, the run object disappears. Its absence is not a success result.

## Quarantine lift

Break-glass does not lift quarantine. Later mutation runs remain blocked until an operator lifts quarantine manually.

Lift a quarantine only when all these facts are true:

- The target state was inspected directly.
- Foreign or residual objects were removed or accepted intentionally.
- The risk of the next mutation run is approved.
- The quarantine object name and UID were verified.

Inspect first:

```bash
kubectl get targetquarantine <quarantine-name> -o yaml
```

Delete the exact object:

```bash
kubectl delete targetquarantine <quarantine-name>
```

Deletion is the lift mechanism. There is no expiry and no spec amendment. Never lift quarantine only because a run object disappeared.

## Emergency suspend

The configured EmergencyControl object is named `global` by default. Setting `spec.globalSuspend: true` halts new forward mutation progression. It does not stop cancellation, deletion routing, cleanup, manual recovery or break-glass recovery.

```bash
kubectl patch emergencycontrol global --type merge \
  -p '{"spec":{"globalSuspend":true}}'
```

Set it back to `false` after the incident:

```bash
kubectl patch emergencycontrol global --type merge \
  -p '{"spec":{"globalSuspend":false}}'
```

If the configured object is absent or unreadable, the controller fails closed for forward mutation.

## Uninstall posture

Do not uninstall the operator while active, deletion-pending or `ManualRecoveryRequired` runs exist. Forced uninstall is itself a break-glass action.

Before forced uninstall:

1. Inventory all runs and recovery records.
2. Preserve run status, receipts, events and quarantine objects.
3. Keep the CRDs installed.
4. Keep TargetQuarantine and RunRecoveryRecord objects.
5. Document every target still under quarantine.

Deleting the operator namespace does not delete cluster-scoped quarantine or recovery records. CRD deletion destroys those objects and is outside the supported recovery posture.
