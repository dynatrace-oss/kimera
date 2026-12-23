# ADR: ApprovalNonce is the durable replay and revocation store

Status: decided. Records seed D7 as amended (A1, 2026-12-23) for TICKET-Go. The first seed
revision made the namespaced ValidationApproval object itself the nonce store; A1 corrects it.

## Context

Replay resistance and pre-consumption revocation need durable evidence that survives deletion of
any namespaced object. A ValidationApproval is namespaced, deletable, and re-creatable from the
same artifact bytes: if it were the store, deletion would erase replay evidence and re-creation
would reset it, so neither consumption nor revocation could rely on it.

## Decision

Add cluster-scoped `ApprovalNonce` in `validation.kimera.dev/v1alpha1`.

- Name: `nonce-<full lowercase hex sha256 of the nonce>`. The full hash is used, so object-name
  collision is the replay/revocation collision mechanism. The record stores no artifact bytes,
  no raw nonce and no key material; the hash name is sufficient for equality.
- Immutable minimal spec: `state` (`Consumed` or `Revoked`), `receipt_digest` (64 hex SHA-256 of
  the compact JWS), `key_id`, `issuer`, `expires_at` (RFC3339), optional `consumed_by` (run UID)
  and `consumed_at`, optional `revoked_at` and a bounded `revocation_reason`. No subject: replay
  enforcement does not need it, and the signed subject stays inside the receipt for the separate
  current-RBAC/policy check.
- Consumption after cryptographic and binding verification is exactly one API-server `create` of
  the record in state `Consumed`, before the first side effect. `AlreadyExists` means the race
  was lost; the reconciler reads the existing object and denies as replay or revoked according
  to its state. There is no update-and-hope transaction.
- Pre-consumption revocation is creation of the same deterministic record in state `Revoked` by
  a narrowly authorized revoker/issuer identity. A consumed record cannot transition to revoked:
  revocation after consumption cannot undo side effects and is incident evidence instead.
  Deleting the ValidationApproval object is never the revocation mechanism.
- No ownerReference to the namespaced ValidationApproval; the record is not deleted with it.
  Retention cleanup may delete a record only after its receipt expiry plus the
  operator-configured retention interval. Before expiry, deletion is forbidden because replay
  evidence would be lost; after expiry the receipt is intrinsically unusable, so deletion cannot
  weaken replay protection.
- ValidationApproval object names may stay deterministic (`appr-<hash truncated to 40 chars>`)
  for idempotent submission, but that naming is not a security control.

The verifier library (`controller/approval`) is lookup-only over this store: it reads state by
nonce hash and treats consumed, revoked and lookup-error as denials. The reconciler owns atomic
creation; the library never creates records.

## Alternatives considered

- ValidationApproval object as the nonce store (first seed revision). Rejected: namespaced
  deletion destroys replay evidence, and the object can be re-created from the same artifact.
- Revocation by deleting ValidationApproval. Rejected for the same reason; revocation is a
  state of the cluster-scoped record, never an absence.
- A separate nonce database outside the API server. Rejected: the API server's object-name
  uniqueness already supplies the atomic collision control, and an external store adds a
  dependency and its own consistency failure modes without adding control.
- Post-consumption revocation transitions. Rejected: they cannot undo side effects and would
  falsify the consumption evidence that incident response needs.

## Consequences

- The reconciler performs verification first and exactly one `create` before the first side
  effect; join, recovery and cleanup paths never re-verify or consult the store.
- The revoker identity needs create permission on cluster-scoped ApprovalNonce objects and
  nothing broader; its authorization is a TICKET permission-matrix entry.
- Retention cleanup must read `expires_at` and apply the operator retention interval; nothing
  else may delete records.
- Deleting the operator namespace, or the whole ValidationApproval, cannot weaken replay
  protection or silently un-revoke a receipt.
- The v1 CRD schema (TICKET) owns field bounds for the spec; this ADR owns the semantics.
