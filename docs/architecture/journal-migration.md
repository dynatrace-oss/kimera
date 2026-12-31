# Journal migration contract

The Python operation journal is versioned so every object side effect has one durable operation
record, with intent committed before the Kubernetes write and recovery writes linked to the
operation they reverse. This document is the contract consumed by external reconcilers.

## On-disk schema

`version: 1` is the historical flat form and is read but never written:

```json
{"operations": [{"action": "make_vulnerable", "exploit_type": "…", "service": "…", "namespace": "…", "timestamp": "…"}]}
```

`version: 2` is the former typed-run form. It is read as migration input but never written.
`version: 3` is the writer's output:

- `RunRecord`: `run_id`, `namespace`, `started_at`, `manual_recovery`
- `OperationRecord`: `operation_id`, `run_id`, `action`, `exploit_type`, `target`,
  `operation_class`, `cleanup_of`, `state`, `digest`, `result`, `bundle_ref`, `intent_at`,
  `applied_at`, `failed_at`, `verified_at`
- `target`: `api_version`, `kind`, `name`, `namespace`, `scope`, `uid`, `resource_version`

All records reject unknown fields. `scope` is `namespaced` or `cluster`; a cluster-scoped object
has a null namespace. New v3 operations require API version, kind, name, scope, and namespace
consistent with that scope. Create intents may lack UID and resourceVersion until the create
response completes them. Migrated legacy operations may retain null identity components when the
older record did not identify the object unambiguously; those components are never fabricated.

`operation_class` is `experiment` or `recovery`. A cleanup delete, rollback, or restore is a
separate recovery operation whose `cleanup_of` is the experiment operation ID it reverses. The
original experiment operation is not the sole record of that cleanup write.

## State machine

| State | Meaning |
| --- | --- |
| `in_progress` | committed before the mutating API call; outcome is not yet known |
| `applied` | the mutation succeeded, carrying the result handle and completed object identity |
| `failed` | the mutation errored before a proven object side effect |
| `cleanup_verified` | cleanup confirmed; the entry is retained with its evidence reference |

A dangling `in_progress` operation is reconciled by observing its typed target, never by
replaying the write. An undetermined observation remains incomplete and blocks automatic
cleanup verification. A pending migrated operation whose kind, name, or scope is null is
identity-incomplete and requires the manual recovery path.

## Migration chain

Migration is deterministic and runs v1 → v2 → v3. It writes a new v3 document atomically to an
explicit target path and never modifies the source file. A same-path source and target is
rejected. Version-aware readers may migrate v1/v2 in memory for legacy compatibility; that does
not count as writing a migrated document.

v1 migration preserves the established UUID5 operation IDs over
`action:exploit_type:service:namespace:timestamp` and synthesizes one run per operation with
`uuid5(namespace, "run:<operation-id>")`. Every v1 entry becomes `applied` because v1 has no
per-operation outcome field.

v2 migration preserves operation IDs, run IDs, timestamps, digests, results, evidence references,
and outcome states, except that v2 `intended` becomes v3 `in_progress`. The four deployment-patch
exploit types (`privileged-containers`, `dangerous-capabilities`, `host-namespace-sharing`, and
`missing-resource-limits`) unambiguously identify an `apps/v1` Deployment whose name is the v2
`service`; those operations migrate with a complete typed reference and preserve UID and
resourceVersion. `apply`, `generate --apply`, `missing-network-policies`, and `rbac-abuse` v2
records are aggregate or otherwise ambiguous. They retain the recorded namespace and null API
version, kind, name, and scope. UID and resourceVersion values explicitly recorded in v2 are
preserved, but they do not make an aggregate reference complete.

Frozen expected outputs live in `tests/fixtures/journal/migration-v1-to-v3.json` and
`tests/fixtures/journal/migration-v2-to-v3.json`.

## Migration mapping

Every operation state maps to one receipt state:

| Operation state | Receipt state |
| --- | --- |
| `in_progress` | `intent-recorded` |
| `applied` | `applied` |
| `failed` | `failed` |
| `cleanup_verified` | `cleanup-verified` |

Every run projects to one ValidationRun phase:

| Run condition | Phase |
| --- | --- |
| all `cleanup_verified` | `Completed` |
| any `in_progress` | `Executing` |
| any `applied` and none `in_progress` | `Observing` |
| only `failed` and `cleanup_verified` | `Completed` |
| `manual_recovery` set | `ManualRecoveryRequired` |

The reference implementation is `kimera.domain.journal.migrate()`. Frozen fixtures under
`tests/fixtures/journal/` and the JSON schema under
`tests/fixtures/journal/receipt.schema.json` let an external reconciler validate its output.

The separate recovery operation records are the Python v3 journal source format. They are not
the ValidationRun status representation. ValidationRun keeps one receipt per planned operation
and advances it in place. No distinct cleanup-intent receipt exists. The persisted `applied`
receipt carries the target identity required before a cleanup delete, and `cleanup-verified`
records the verified outcome.

## Storage locations and atomicity

Unguarded compatibility delegates still use `.kimera-state.json` in the process working
directory. Guarded journals are path-explicit and live in `journal.json` under
`<state_dir>/<sha256(cluster_uid+namespace_uid)[:16]>/`; they are never derived from the working
directory. `kimera.container.environment.run_journal.open_run_journal()` adapts the canonical
v3 document to the guarded-state envelope: it preserves `version`, `runs`, and `operations`,
adds `schema_version` plus the run/environment/profile correlation fields, validates those
fields on open, and treats missing, unreadable, corrupt, or mismatched state as an error.
Guarded-envelope writes go through `StateStore` so owner, permission, symlink, and atomic-write
checks are enforced.

Writes use a same-directory temporary file, file fsync, atomic rename, and directory fsync.
Non-POSIX platforms fail closed. The journal remains bounded to 1000 operations and 1 MiB.

## Size and redaction

A receipt is a correlation record keyed by `operation_id` and `run_id`; it does not embed the
full typed object reference, object specifications, secret values, or secret-derived hashes. Its
keys remain `operation_id`, `run_id`, `state`, `target_uid`, `digest`, `result`, and
`bundle_ref`, and serialization is at most 1 KiB. If bounded optional values cannot all fit,
the projection drops optional values in the order `result`, `bundle_ref`, `digest`, `target_uid`
rather than truncating a correlation reference or exceeding the bound. Typical receipts retain
every value.

Cleanup evidence is the bounded scalar set itself until a reconciler populates `bundle_ref` from
an external EvidenceBundle. A secret is dropped or replaced by a constant `<redacted>` marker,
never hashed.

## Cleanup safety

The target's UID and, when required as a precondition, resourceVersion are recorded before a
delete or rollback write. Create operations may begin without a UID but must complete the typed
reference after successful creation. Cleanup deletes a created resource only under the recorded
preconditions; a UID mismatch or server conflict produces no delete. The run needs manual
recovery only when an earlier operation was already applied. Deployment patches are reverted by typed recovery operations, never by name-only or
whole-object replacement.
