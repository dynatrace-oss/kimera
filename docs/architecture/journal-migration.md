# Journal migration contract

The Python operation journal (`.kimera-state.json`) is versioned and hardened so that every
mutating CLI invocation is one run and every side effect is one operation, with intent recorded
before the mutation and cleanup evidence retained. This document is the contract the Go
operator reconciler consumes.

## On-disk schema

`version: 1` is the historical flat form and is read but never written:

```json
{"operations": [{"action": "make_vulnerable", "exploit_type": "…", "service": "…", "namespace": "…", "timestamp": "…"}]}
```

`version: 2` is the writer's output. `runs` holds one record per invocation; `operations` is
keyed by `operation_id` and references its `run_id`:

- `RunRecord`: `run_id`, `namespace`, `started_at`, `manual_recovery`
- `OperationRecord`: `operation_id`, `run_id`, `action`, `exploit_type`, `service`, `namespace`,
  `state`, `target_uid`, `resource_version`, `digest`, `result`, `bundle_ref`, `intent_at`,
  `applied_at`, `failed_at`, `verified_at`

A v1 file migrates in memory and idempotently: each v1 operation becomes its own synthesized run
(UUID5 over the entry's fields) with state `applied`.

## State machine

| State | Meaning |
| --- | --- |
| `intended` | recorded before the mutating API call, carrying the target UID and digest |
| `applied` | the mutation succeeded, carrying the result handle |
| `failed` | the mutation errored; nothing to clean up |
| `cleanup_verified` | cleanup confirmed; the entry is retained with its evidence reference |

A dangling `intended` is reconciled by observing the recorded target, never by replaying it:
present → `applied`, absent → `failed`.

## Migration mapping

Every operation state maps to one receipt state:

| Operation state | Receipt state |
| --- | --- |
| `intended` | `intent-recorded` |
| `applied` | `applied` |
| `failed` | `failed` |
| `cleanup_verified` | `cleanup-verified` |

Every run projects to one ValidationRun phase:

| Run condition | Phase |
| --- | --- |
| all `cleanup_verified` | `Completed` |
| any `intended` | `Executing` |
| any `applied` and none `intended` | `Observing` |
| only `failed` and `cleanup_verified` | `Completed` |
| `manual_recovery` set | `ManualRecoveryRequired` |

The reference implementation is `kimera.domain.journal.migrate()`; frozen fixtures under
`tests/fixtures/journal/` and the JSON schema under
`tests/fixtures/journal/receipt.schema.json` let the Go reconciler validate its output.

## Size and redaction

A receipt is at most 1 KiB of bounded scalars, a digest, and a `bundle_ref`; it carries no
payload. The journal is bounded to 1000 operations and 1 MiB and fails closed on overflow.
Cleanup evidence is the bounded scalar set itself until the Go reconciler populates `bundle_ref` from an
external EvidenceBundle. A secret is dropped or replaced by a constant `<redacted>` marker, never
hashed.

## Cleanup safety

The target's UID (and, for created resources, its resourceVersion) is captured at intent time.
Cleanup deletes a created resource only under a `uid`+`resourceVersion` delete precondition; a
UID mismatch or a server `409` produces no delete and marks the run `ManualRecoveryRequired`.
Deployment patches are reverted by revision, never a name-only patch.