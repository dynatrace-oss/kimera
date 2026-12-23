# ADR: trust-bundle rotation is restart-based

Status: decided. Records amendment A3.4 of the operator foundation design for TICKET-Go.
Seed D6 left the rotation mechanism to the track: a ConfigMap update with rollout-independent
reload, or a restart. This ADR selects restart and prohibits hot reload in v1.

## Context

The trust bundle (`kimera-trust-bundle/v1`) carries the Ed25519 public keys, issuer identities,
audience and revocation fingerprints the receipt verifier trusts. It is distributed as a
ConfigMap in the operator namespace — public keys are not secret — mounted read-only. The
verifier library (`controller/approval`) is immutable after construction: `NewVerifier` parses
the document once and the instance carries no swap, watch or reload path, so it is safe for
concurrent use without synchronization.

A rotation decision must answer how a new bundle takes effect and what happens when the bundle
is invalid, without weakening the fail-closed posture.

## Decision

v1 rotation is restart-based. The operator process loads the bundle once at startup and a
verifier instance serves for the life of the process.

- **A ConfigMap update alone does not rotate effective trust.** Kubelet propagates mounted
  ConfigMap content into pods asynchronously, on its sync and cache TTL, and not at all for
  `subPath` mounts. Even after the file content changes, the running process has already
  parsed the old document. Neither the file update nor the process noticing it constitutes
  rotation.
- **Rotation requires a rollout.** Rotating trust means changing the bundle and rolling the
  operator deployment so every replacement pod constructs its verifier from the new document.
  The deployment track (TICKET) owns the mechanics; the standard mechanism is a checksum
  annotation of the bundle content in the pod template, so a ConfigMap change alone forces
  new pods. Until the rollout completes, old pods serve the old trust and new pods serve the
  new trust; both are internally consistent because each process trusts exactly one document.
- **An invalid bundle fails startup closed.** `NewVerifier` rejects malformed documents, so a
  process that cannot parse its bundle must not start serving. A bad rotation therefore
  surfaces as pods failing to become ready — a loud, rollback-able deployment symptom — never
  as a verifier running with partial or ambiguous trust.
- **Rotation with availability uses key overlap.** The bundle format admits multiple keys.
  To rotate a signing key without denying in-flight receipts: publish old and new keys
  together in one bundle and roll out; switch issuers to the new key; then remove the old key
  and roll out again. Emergency removal of a compromised key is the same mechanism with the
  overlap skipped — receipts signed under it are denied at once, which is the intended
  fail-closed effect — and pre-consumption receipt revocation through an ApprovalNonce record
  in state `Revoked` remains available per the nonce-store ADR.
- **Rollout-independent hot reload is prohibited in v1.** A reload design needs a defined
  safe-swap surface: file watching, reparse ordering, mid-verification trust transitions and
  the synchronization to keep them race-free. That surface adds a concurrent trust-swap
  failure class — including transient mixed-trust windows and reload-time crash or partial
  states — with no compensating need, because the rollout already exists for every bundle
  change and key overlap preserves availability through it.

## Alternatives considered

- **ConfigMap watch with in-process reload.** Rejected for v1: it adds the concurrent
  trust-swap surface above. The immutable verifier already gives concurrent use with no
  synchronization, and no consumer needs faster-than-rollout rotation.
- **subPath or environment injection.** Rejected: `subPath` mounts never propagate updates,
  and environment variables are fixed at process start, so both are restart-only channels
  that pretend to be less. The decision states the restart requirement explicitly instead of
  inheriting it accidentally.

## Consequences

- The verifier library needs no reload code: the restart decision is exactly the immutability
  the library already implements.
- TICKET owns the checksum annotation and the startup wiring that fails the process on
  bundle load error; this ADR owns the requirement.
- Operators rotating keys must plan two rollouts (overlap, then removal) when availability of
  in-flight receipts matters, or accept immediate denial when it does not.
- If a future version demonstrates a need for faster-than-rollout rotation, this decision is
  revisited as a versioned contract change with a defined swap mechanism, concurrency proof
  and tests; until then no hot-reload surface may be added.
