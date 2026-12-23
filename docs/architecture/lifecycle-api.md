# Lifecycle API

The mutation-lifecycle CRD APIs: five kinds in `validation.kimera.dev/v1alpha1` and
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

The mapping is one-to-one; no CRD key is dropped and no document key is invented. Set-valued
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
namespaced object.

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
  103,990 bytes measured through envtest on both minors, inside the reconciler's 256 KiB
  budget. The CRD's contribution is field-level bounds; the byte ceiling is
  reconciler-enforced.
- SSA unknown-field rejection is HTTP 500 rather than 4xx at v1.35.0, measured in the
  evidence-CRD harness (upstream kubernetes/kubernetes#139253). This matrix does not rely on
  the SSA write form; strict-validation enforcement uses create/update with
  `fieldValidation=Strict`.

## Version floor

Minimum supported minor Kubernetes 1.30, newest tested minor 1.35. Evidence:
openspec/changes/lifecycle-crd-apis/design.md D2. The matrix runs the full validation suite
against envtest control planes v1.35.0 and v1.30.3 and fails rather than skips when either
binary set is missing. `request.options.fieldValidation` inside ValidatingAdmissionPolicy,
the floor's key open question, is confirmed working at 1.30: the strictness policy denies
non-strict writes on both minors.

## Generation pipeline

Types carry kubebuilder markers; pinned controller-gen v0.20.1 generates deepcopy and CRDs
into `controller/config/crd/bases/`; `bash tools/go-checks.sh go-generate` regenerates
everything including the reference document. `go-check` regenerates into a temporary copy and
fails on any diff, so stale generated output cannot merge.
