# Lifecycle API

The mutation-lifecycle CRD APIs: eight kinds in `validation.kimera.dev/v1alpha1` and
`remediation.kimera.dev/v1alpha1`, plus the two evidence kinds migrated into the same
generation pipeline. Field-by-field reference with every enum and bound:
[lifecycle-api-reference.md](lifecycle-api-reference.md) (generated, do not hand-edit).

## Kinds

| Kind | Group | Scope | Purpose |
|---|---|---|---|
| ValidationRecipe | validation.kimera.dev | cluster | embedded recipe document, immutable |
| ValidationRun | validation.kimera.dev | namespaced | one mutation run bound by digest |
| ValidationApproval | validation.kimera.dev | namespaced | signed approval artifact projection |
| ApprovalNonce | validation.kimera.dev | cluster | durable replay/revocation record |
| TargetQuarantine | validation.kimera.dev | cluster | exact-target mutation block after unproven cleanup |
| EmergencyControl | validation.kimera.dev | cluster | cluster-wide forward-mutation suspend control |
| RunRecoveryRecord | validation.kimera.dev | cluster | operator attestation for guarded break-glass recovery |
| OperationOutput | validation.kimera.dev | namespaced | immutable per-operation execution evidence manifest |
| RemediationPlan | remediation.kimera.dev | namespaced | remediation lifecycle, separate authorization domain |

ValidationRun targets pin exact workloads in the nested exact-target shape (amendment A4):
`target.namespaces[]` is keyed by namespace name, and each entry's optional `workloads[]`
pins up to 8 exact object UIDs inside that namespace — entries carry kind, name and the exact
object UID, no label-selector late binding. The containing namespace entry is the namespace
binding, so a workload outside a declared target namespace is unrepresentable and no
membership validation exists or is needed. Total explicit workload capacity is exactly 64 by
construction (8 namespaces times 8 workloads). The superseded flat `target.workloads` shape
and the workload `namespace` member fail strict admission as undeclared fields.

## Mutability discipline

ValidationRecipe: the whole spec is immutable (`self.spec == oldSelf.spec`); delete and
recreate is the only mutation path. ValidationRun: `recipeRef`, `recipeDigest`, `planDigest`
and `target` immutable; `approvalRef` set-once (attachable while absent); `cancel` monotone
(never returns to false or absent); `suspend` and `deadline` freely mutable. ValidationApproval:
`spec.receipt` immutable; `status.consumedBy` immutable once set. ApprovalNonce: the whole spec
immutable. RemediationPlan: `targetRef`, `proposalDigest` and change material immutable —
exactly one of `changeSet`/`gitopsRef` for both the change and the required rollback, the XORs
CEL-enforced — control fields as in ValidationRun. Every rule is CEL enforced by the API
server, verified in envtest on both tested minors.

## Recipe digest reconstruction

The CRD spec keys are camelCase per API conventions; the recipe document vocabulary is
snake_case. Digest reconstruction re-serializes spec fields into the document shape, sorts
every set-valued array by ascending ASCII byte value, and hashes the RFC 8785 canonical JSON
with the version-domain string inside the hashed content. No digest is stored in the document.
Key mapping:

| CRD spec key | Document key |
|---|---|
| version | version |
| preconditions | preconditions |
| targetSelector.namespaces | target_selector.namespaces |
| risk | risk |
| trustedOperation | trusted_operation |
| expectedSignals | expected_signals |
| evidenceRequirements | evidence_requirements |
| cleanup | cleanup |
| requiredCapabilities | required_capabilities |
| operations[].type | operations[].type |
| operations[].parameters[].name | operations[].parameters[].name |
| operations[].parameters[].value | operations[].parameters[].value |
| budgets.operations | budgets.operations |
| budgets.mutations | budgets.mutations |
| budgets.wallClockSeconds | budgets.wall_clock_seconds |
| budgets.concurrency | budgets.concurrency |
| observationWindow | observation_window |

`observationWindow` is optional and appears in the document only when present; the typed
decode-and-encode round-trip canonicalizes equivalent duration spellings so they share one
digest on both the external-document and CRD-reconstruction paths. Otherwise the mapping is
one-to-one; no CRD key is dropped and no document key is invented. Set-valued
arrays (preconditions, expectedSignals, evidenceRequirements, requiredCapabilities,
targetSelector.namespaces) are `list-type: set` in the schema, so distinctness is structural
and the sort order for hashing is well-defined.

## Nonce and approval naming

ApprovalNonce object names are the deterministic `nonce-<full lowercase hex sha256 of the
nonce>`; object-name collision enforced by the API server is the replay/revocation collision
mechanism. The full hash is used so collision resistance is the hash function's. The raw nonce
is never stored: the hash name is sufficient for equality, and the schema cannot verify
derivation without the raw value, so correct derivation is creator discipline while uniqueness
is the only property the control needs. ValidationApproval names should be
`appr-<sha256 of the nonce truncated to 40 hex chars>` for idempotent submission; that naming
is not a replay control and is not enforced by the schema. ApprovalNonce, not the approval
object, is the authoritative replay/revocation store, and it carries no ownerReference to any
namespaced object. Post-consumption reconstruction requires the typed nonce record as
independent self-consumption evidence; approval status alone never authorizes reconstruction,
and without the record the reconciler verifies normally or denies.

## ValidationRun reconciliation

The experimental operator reconciles one ValidationRun at a time through nine phases:
`Accepted`, `AwaitingApproval`, `Preparing`, `Executing`, `Observing`, `Cleaning`,
`CleanupVerified`, `Completed` and `ManualRecoveryRequired`. `ManualRecoveryRequired` is a
recovery halt, not an outcome. It can resume into `Cleaning` through the machine-owned T19
transition after the recovery interval and complete guard re-acquisition.

| Transition | Required fact |
|---|---|
| none → `Accepted` | first reconcile initializes status |
| `Accepted` → `AwaitingApproval` | recipe digest, target shape and static budgets validate |
| `AwaitingApproval` → `Preparing` | the receipt verifies and this run's exact nonce consumption is durable |
| `AwaitingApproval` → `Cleaning` | denial, approval-await expiry, cancellation or deadline |
| `Preparing` → `Executing` | live environment identity, pinned targets, budgets, registry membership, exact permission preflights, quarantine evaluation and complete guard acquisition pass |
| `Preparing` → `Cleaning` | any preparation check fails |
| `Executing` → `Observing` | every serial operation reaches a terminal receipt state |
| `Executing` → `Cleaning` | operation failure, cancellation or deadline |
| `Observing` → `Cleaning` | evidence completes or the bounded observation window ends |
| `Cleaning` → `CleanupVerified` | every applied object is verifiably absent and no intent remains unresolved |
| `Cleaning` → `ManualRecoveryRequired` | structural residue, foreign replacement or persistent uncertainty is proven |
| `CleanupVerified` → `Completed` | direct post-cleanup verification proves no run-labeled residue |
| `CleanupVerified` → `ManualRecoveryRequired` | residue exists or cleanliness cannot be proven within the bounded retry budget |
| `ManualRecoveryRequired` → `Cleaning` | T19: the recovery interval expires and the complete target-lock and semaphore set is re-acquired |
| `Completed` | terminal replay performs no work in v1alpha1 |

Outcome is written only in the single status transition into `Completed`; every other phase
transition clears or omits it. Failure outranks deadline, deadline outranks cancellation or
approval-await expiry, and success is lowest precedence. Cancellation and deadline route
through cleanup while cleanup remains unproven. Cleanup itself does not stop or reverse,
because cleanup is the safety mechanism.

`spec.suspend` and the configured EmergencyControl object's `spec.globalSuspend` suppress
forward mutation at the effect points: handlers still run for suspended
runs, because fact assembly — reads and non-persisting dry-run prepares — is not a side effect
on the target environment. Suspend forbids forward mutation: no approval-nonce consumption
in `AwaitingApproval`, no operation execution in `Executing`, no forward progression effect in
any phase. Machine-directed failure transitions into `Cleaning` are
written regardless of suspension, because evidence facts outrank the suspend hold in the pure
transition machine. Cancellation and deadline routing is unaffected because cleanup is the
safety mechanism, not forward progression, and `Cleaning` and `CleanupVerified` never suspend.
An absent or unreadable EmergencyControl fails closed as global suspension for mutation runs.
Phase decisions are made only by the pure transition machine, evaluated inside the status
write against the fresh object; handlers establish evidence facts and the single decision
application derives the next phase from them.

Executor errors carry a typed taxonomy at the executor boundary: `ambiguous`, `retryable`,
`definite`, `foreign`, `permission` and `policy-denied`. Admission denials surface as
`policy-denied` and fail the operation terminally without retry; RBAC denials surface as
`permission` and produce the bounded blocked requeue; `definite` and `foreign` fail the
receipt without retry; everything else degrades toward bounded requeue, never toward terminal
failure. A permission failure must carry the attempted operation as typed evidence through
the executor seam, and the evidence is valid only when it names at least a non-empty verb and
resource; one without valid evidence is a non-retryable executor contract violation that fails
closed — terminal validation evidence in the forward direction, structural cleanup evidence
in the reverse direction — and never enters the retry windows. The initial prepare and
initial execute boundaries enforce the same contract as the recovery boundaries, and invalid
evidence never produces the operator-facing blocked condition. ValidatingAdmissionPolicy
denials arrive at the API as 422 `Invalid` carrying the policy name in the message, measured
on both minors — not as 403 — and are distinguished from shape-invalid input by that
admission shape. Prepare enters the same taxonomy at the operation-submachine boundary
exactly as Execute, Observe and Cleanup do: in the forward direction a policy-denied or
definite prepare is a non-retryable validation failure of the operation as planned, while in
the cleanup direction an absent target namespace is positive proof of object absence — a
namespaced object cannot exist in a namespace that does not exist — and verifies cleanup in
place with the evidence recorded on the receipt.

The transition into `CleanupVerified` atomically records `CleanupVerified=True` with reason
`CleanupComplete<Outcome>`. That reason freezes the pending outcome using the terminal-failure,
deadline, cancellation, approval-expiry and concluded-evidence-incompletion facts present in
the same status write. Inconclusive evidence weights failure-class: a run whose evidence chain
cannot be validated never completes as a success, while the fact never writes a terminal cause. A cancel or
deadline fact committed after that write cannot change the outcome. A cancel or deadline fact
committed before the write is included because proof was not yet durable. The concrete
reconciler recomputes this outcome on every conflict retry, so a conflict cannot attach stale
pre-conflict facts to the durable proof. A post-cleanup scan error does not erase that proof.
The condition keeps the frozen reason, and its message records the bounded verification
uncertainty.

The post-cleanup scan lists the owned object kinds of the bound plan. If the pinned recipe
cannot be loaded, validated or bound, it lists those of every catalog entry. A clean scan of
such a run completes it only when the run has no receipts.

A run with no receipts has executed nothing, because every effect follows its intent receipt.
Unless it passed through manual recovery, a pinned-target mismatch is then not post-cleanup
drift: the run completes with its frozen outcome and creates no quarantine. Run-labeled residue
and a failed target read still block completion.

Every object-writing operation follows durable intent, execution, outcome recording and
direct-reader observation. Each planned operation has one receipt, advanced in place through
`intent-recorded`, `applied`, `failed` and `cleanup-verified`. Receipt states are monotone:
they never regress, and terminal states never change. Execution, observation and cleanup share
one phase-independent operation submachine. Mutation runs enter `Preparing` only behind exact
target-lock leases and one global mutation-semaphore slot. The semaphore is acquired before the
complete target-lock set, work starts only with both held, and cleanup or recovery retains the
guards until target quarantine is durable. The executor prepares the canonical object shape
once through a server dry-run — measured byte-identical to what the API server persists, on
both minors — and execution, observation and cleanup all consume that prepared shape, so
adoption compares server truth against server truth without a hand-maintained default mirror.
Only the generated selector identity is excluded, because it is keyed to a per-create random
UID the dry-run cannot predict. Cleanup runs in reverse operation order. A dangling
`intent-recorded` receipt in cleanup is resolved by observation, never by blind conclusion.
For output-channel operations, exact owned output adoption verifies the forward outcome and a
foreign object is durable residual evidence. Proven absence under a persisted intent is
unjournaled ambiguity routed to ManualRecoveryRequired — the intent journal cannot prove
whether execution started, so the never-created case is included in that ambiguity and absence
alone never verifies a dangling output-channel intent. Foreign evidence carries the object's typed identity — kind,
namespace, name, UID and the untrusted operation label — through the observation and cleanup
seams. The reference is valid only when kind, name and UID are non-empty; namespace and the
operation label may be empty. A foreign result without a valid reference is the same contract
violation. Before any manual-recovery transition caused by cleanup-discovered foreign
evidence, the foreign UID is durable in a representative residual receipt synthesized
idempotently while the original receipt is still nonterminal. The original receipt advance,
the blocking condition and the structural decision then commit in the one atomic cleanup
decision write, without rewriting the original receipt's recorded target UID or result — so a
transient write failure re-evaluates the foreign path from durable state instead of losing the
escalation, and an unlabeled foreign object still drives manual recovery without the
post-cleanup scanner. Deletion starts only for a receipt persisted as `applied`, and it
deletes only the recorded object UID. `cleanup-verified` is written after absence is observed.
The reconciler does not enter `CleanupVerified` while any receipt or object absence remains
unproven.

Every status write is a typed patch — phase, outcome, conditions and receipts in one
validated value. The writer validates phase legality, outcome discipline, receipt monotonicity
and bounds before application, and conflict retry re-derives the patch from the freshly read
object, so a decision is never applied against facts that changed after it was computed.
Arbitrary mutation callbacks do not exist below this seam.

The API permits 64 receipts. The reconciler reserves 8 of those slots for representative
foreign-residual evidence, so preparation rejects an effective planned-operation count above
56 with reason `ReceiptsExceedResidualReserve`. This is reconciler-enforced after recipe
ceiling and RunBudget override resolution; it is never silent truncation. Foreign residual
evidence is representative rather than exhaustive. Unknown or colliding operation labels on
foreign objects do not key residual receipts. When more than 8 foreign residuals exist, 8
representative receipts are persisted before `ManualRecoveryRequired`, and the blocking
condition message carries the total observed count.

Production execution is closed in v1alpha1: the operator's executor registry is intentionally
empty, so a recipe operation fails before any executor object is created until typed handlers
land. The operator elects a leader through the `kimera-controller-leader` Lease in `kimera-system`. A second replica stays idle until the leader releases the Lease or stops renewing it.
The operator informer cache is restricted to the operator namespace — the only namespace the
generated RoleBinding can list and watch — and a missing informer fails the read rather than
silently creating an unscoped one; security-critical reads use the direct API reader
regardless.
ValidationRun carries finalizer `validation.kimera.dev/run-cleanup` from first reconcile. Deletion
never bypasses cleanup: cleanup-unproven runs continue through cleanup, MRR runs retain the
finalizer for recovery or guarded break-glass, and verified-complete runs remove it without
re-proving current cluster state. Finalizer and lock writes use the ValidationRun main resource
because CRDs expose no separate finalizers endpoint; CEL spec immutability and admission policy
bound that breadth. A run that passed through ManualRecoveryRequired can complete only with
outcome `CleanupFailed`; the machine-owned `RecoveryResumed` reason channel on
`CleanupVerified` carries the passage fact until the proof write. TargetQuarantine is durable
exact-target evidence, has no expiry, blocks later mutation runs, and is lifted only by verified
same-run cleanup or deliberate operator deletion. RunRecoveryRecord processing copies residual
evidence before finalizer removal, assures quarantine, sweeps residual locks and semaphore
slots, and never writes a successful run outcome. Operator recovery procedures are in
[operator-recovery-runbook.md](../security/operator-recovery-runbook.md).

## Terminal facts and the OperationOutput channel

ValidationRun status carries three machine-owned terminal fields beside the condition
vocabulary. `terminalCause` is the closed failure taxonomy (`validation-failure`,
`approval-denial`, `preparation-failure`, `budget-failure`, `execution-failure`), written at
most once in the same status patch that first records the corresponding terminal evidence;
approval wait expiry, cancellation and deadline expiry carry no cause because they are
operational facts. `fixedCompletionOutcome` is the frozen terminal outcome, append-once with
one monotonic exception: a transition into ManualRecoveryRequired may replace an ordinary
frozen value with `CleanupFailed`, because every run passing through manual recovery can
complete only that way. `cleanupFailure` is the structural cleanup fact written only on first
ManualRecoveryRequired passage (or by the bounded upgrade migration); its `class` reuses the
closed TargetQuarantine vocabulary and its `reason` is a closed kebab-case enum, with
class-reason consistency enforced by object-level CEL. Every transition rule is root-scoped
CEL with transition-scoped ratcheting: pre-upgrade objects already in a terminal or halting
phase remain readable, while every new transition into `CleanupVerified`,
`ManualRecoveryRequired` or `Completed` must carry `fixedCompletionOutcome`, every new
ManualRecoveryRequired transition must carry `terminalCause` and `cleanupFailure`, and every
new Completed transition requires `outcome` equal to `fixedCompletionOutcome`. Legacy objects
missing the additive fields are classified evidence states (`legacy-completed-terminal`,
`legacy-cleanup-proof-unmapped`, `legacy-manual-recovery-evidence`), never proof of success,
and the bounded upgrade migration is the only backfill path.

OperationOutput is the bounded execution-output channel: at most one immutable object per
operation instance, in the operator namespace, named `opout-<operation UUID>`. The spec
carries exactly four required immutable fields — `runUid` and `operationId` as exactly 36
lowercase UUID characters, `outputDigest` as exactly 64 lowercase hexadecimal characters, and
`output` as the canonical operation-output/v1 document, a nonempty string of at most 16,384
characters preserving the exact canonical bytes covered by the digest. It has no status
subresource and is never updated or deleted by the controller; retention follows the
ValidationRun lifecycle through ownerReference garbage collection (exactly one controller
ownerReference, `blockOwnerDeletion=false`). The writer validates the canonical document
against the registry entry schema before creation, writes before the receipt outcome
advances, adopts an exact same-name object only after revalidating run identity, operation
identity, output digest, embedded invocation digest and ownerReference, and classifies every
mismatch as foreign evidence that is never corrected or deleted. The object is persistent
evidence infrastructure: it is not target mutation, not a primary experiment object, not
target-side residue, and not an EvidenceBundle; mutation-cost and cleanup-cost accounting
exclude the write.

Registry v1 target scope is singular, and the rejection is deterministic: a run selecting
multiple namespaces or multiple explicit workloads fails validation with
`ScopeTargetMismatch` before any effect, and one recipe cannot mix namespace-scope and
workload-scope operations because no single target shape satisfies both entry kinds. These
are fail-closed v1 limitations, not runtime accidents.

The `admission_dry_run` measurement is actor-specific evidence: it measures the response of
foreign admission control in the target namespace to a controller-issued server-side dry-run
Pod. It never measures the Kimera runner policy because the approved dry-run exemption skips
that policy, and it is not a prediction of the response for any other actor — a Job-created
Pod is written by the cluster Job controller under its own control-plane identity, not by the
Kimera controller. Reports must not present the result as runner-policy evidence or
as actor-independent evidence.

## Measured semantics

Measured in envtest on v1.35.0 and v1.30.3; identical on both unless stated:

- Parameters are flat bounded name/value lists (listType=map keyed by `name`, at most 32
  entries, `value` at most 1024 characters) in recipe operations and remediation change
  material. No free-form or nested-open content is representable anywhere in these APIs; the
  earlier preserve-unknown-fields representation and its null-pruning semantics are gone.
  Design detail: openspec/changes/lifecycle-crd-apis/design.md respin section.
- Every timestamp is a bounded string: `format: date-time`, maximum length 32, RFC 3339
  pattern. Valid-shape fractional-second strings of 33+ characters are rejected; the
  nanosecond 30-character form is accepted. `metav1.Time` is not used anywhere because
  controller-gen drops MaxLength markers on it (measured); conditions use the owned bounded
  condition type for the same reason, so `apimeta` helpers do not apply and reconcilers
  manage entries directly.
- Structured field attribution on status-subresource write rejections is reported with the
  full `status.` prefix at v1.35.0 and relative to the status root at v1.30.3 (measured).
  Strict-decoding failures for undeclared fields are HTTP 400 carrying the exact quoted
  field path, a distinct failure class without structured causes.
- Transition rules attach at spec or nested-type level rather than the object root wherever
  attribution matters: root-attached rules produce rejections without field attribution
  (measured).
- Worst-case serialized ValidationRun status (64 maximal receipts, 8 maximal conditions):
  104,228 bytes measured through envtest on both minors, inside the reconciler's 256 KiB
  budget. The CRD's contribution is field-level bounds; the byte ceiling is
  reconciler-enforced.
- SSA unknown-field rejection is HTTP 500 rather than 4xx at v1.35.0, measured in the
  evidence-CRD harness (upstream kubernetes/kubernetes#139253). This matrix does not rely on
  the SSA write form; strict-validation enforcement uses create/update with
  `fieldValidation=Strict`.

## Version floor

Minimum supported minor Kubernetes 1.30, newest tested minor 1.35. Evidence:
openspec/changes/lifecycle-crd-apis/design.md D2. The matrix runs the full validation suite
against envtest v1.35.0 and v1.30.3 and fails rather than skips when either
binary set is missing. `request.options.fieldValidation` inside ValidatingAdmissionPolicy,
the floor's key open question, is confirmed working at 1.30: the strictness policy denies
non-strict writes on both minors.

## Generation pipeline

Types carry kubebuilder markers; pinned controller-gen v0.20.1 generates deepcopy and CRDs
into `controller/config/crd/bases/`; `bash tools/go-checks.sh go-generate` regenerates
everything including the reference document. `go-check` regenerates into a temporary copy and
fails on any diff, so stale generated output cannot merge.
