# Approval issuer

Status: experimental and unreleased. This page describes the Go package `controller/approval/issuer`.

## Context

The verifier in `controller/approval` accepts only receipts that a trusted key signed. The
issuer package creates those receipts. It signs one receipt for one run plan and one
authenticated subject. It writes an audit record for every issue and every refusal.

The issuer never edits a trust bundle. The bundle belongs to the operator
(`controller/approval/issuer/issuer.go:3-4`).

## Decision

### Receipt fields

The issuer emits a compact JWS with algorithm `EdDSA`. The header holds `alg` and `kid`.
The payload holds these members:

- `v`: `validation-receipt/v1`.
- `iss` and `aud`: the issuer and audience from `Config`.
- `sub`: the subject from the caller's authentication layer. No request body sets it.
- `nonce`: 128 random bits, base64url encoded.
- `iat` and `nbf`: the issue time, truncated to the second.
- `exp`: the issue time plus the TTL.
- `cluster_uid`, `namespace_uids` and `target_uids`.
- `recipe_digest`, `plan_digest` and `permitted_risk`.
- `budget`: optional. Unset members are omitted.

The receipt must stay within 4096 bytes. The issuer refuses a larger receipt
(`issuer.go:30`, `issuer.go:330-332`).

### Plan binding

The issuer recomputes the plan digest with `runplan.RenderedPlanDigest`. The digest must match
`Simulation.PlanDigest`. A mismatch refuses the request with `ErrPlanMismatch`
(`issuer.go:234-236`).

### Risk check

`checkRisk` enforces two orderings:

- The permitted risk must be at least the recipe risk (`ErrRiskBelowRecipe`).
- The recipe risk must be at least the risk of each invocation (`ErrRecipeRisk`).

A caller cannot lower the recipe risk to downgrade a receipt (`issuer.go:288-289`).

### Lifetime

`MaxTTL` is the only lifetime cap. A request TTL of zero selects the issuer default TTL.
The issuer refuses any TTL above `MaxTTL` with `ErrTTLTooLong` (`issuer.go:237-243`).

The verifier has no maximum-lifetime constant and no clock-skew constant. It checks two things
only. The `exp` value must be after `nbf` (`receipt.go:139-141`). The current time must fall
inside the window from `nbf` to `exp` (`approval.go:212-217`).

### Clock

The issuer takes `iat` and `nbf` from its own clock. If the issuer clock runs ahead of the
verifier clock, the verifier denies the receipt with `ErrNotYetValid`. The denial lasts until
the verifier clock reaches `nbf`. The verifier allows no tolerance.

### Revocation

`Revoke` writes an audit record with outcome `revoked`. It also adds the key identifier to an
in-process set. After that, `Issue` refuses to sign with that key (`ErrKeyRevoked`).

`Revoke` does not change what the verifier accepts. The verifier reads revoked keys from the
`revoked_keys` member of the trust bundle (`bundle.go:30`, `bundle.go:86-96`). The bundle
change is an operator change.

### Audit

Each `AuditRecord` holds the event, outcome, issuer, subject, digests, key identifier and the
nonce hash. It never holds the receipt, the signature or the raw nonce (`issuer.go:56-69`).

The sink write gates the result:

- A failed write after a successful build withholds the receipt (`issuer.go:186-188`).
- A failed refusal write returns the refusal and the write error together.

### Signing

The `Signer` interface signs the JWS signing input. The key identifier is the lowercase hex
SHA-256 of the raw public key (`signer.go:14-15`, `signer.go:36-37`).

`Rotator` keeps the retired key identifiers. Operators keep those trust bundle entries until
the old receipts expire (`signer.go:62-63`). The rotation procedure is in
[trust-bundle-rotation.md](trust-bundle-rotation.md).

### Deployment

The package is a library. It has no entrypoint and starts no service.

## Consequences

- Receipt verification and replay control stay outside this package. The verifier reads
  nonce state, and the reconciler creates the records. See
  [approval-nonce-store.md](approval-nonce-store.md).
- Operators must keep the clocks of the issuer and the verifier in step. The verifier does not
  tolerate a skew.
- A revoked key stops new receipts from this issuer. Receipts already signed with that key
  stay valid until the bundle lists the key as revoked.
