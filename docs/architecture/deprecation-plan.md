# Deprecation plan

This document is the removal contract for the migration: the targets, the waves, the proof for
each removal. The plan executes in wave 5 and is written before any removal starts. The
sequence and slice order are in `migration-sequence.md`.

## Classification rule

Every behavior the baseline characterizes carries one of two classes, mirrored in
`tests/dualrun/fixtures/scenarios.yaml`:

- **contract** — compatible behavior the migration must preserve where safe. Deprecation does
  not apply; the frozen contracts guard these behaviors continuously.
- **removal** — unsafe legacy behavior the migration is expected to remove. These are the
  deprecation targets. Their disappearance is a success condition, proven by divergence in the
  dual-run harness, not a regression.

## Deprecation targets

| Target | Legacy behavior today | Replacement | Removal wave |
| --- | --- | --- | --- |
| Free-form generated-YAML application | `kimera apply` writes generated YAML to the API directly | RemediationPlan creation plus status reads | 5 |
| Non-interactive auto-apply | `generate --yes` style flows apply without review | ValidationRun/RemediationPlan lifecycle with approval | 5 |
| Direct kubectl subprocesses | rollback shells out to kubectl | operator-mediated recovery operations | 5 |
| In-pod shell execution | exec transport runs shell commands in pods | typed probes with exact added privileges | 5 |
| Recipe-supplied shell fragments | validation families execute free-form Bash | typed operations from the operation registry | 3–5 (conversion, then removal) |
| Direct mutation entry points | CLI/MCP paths mutate the API outside the operator lifecycle — apply writes objects directly, revert deletes them directly | every mutation creates a ValidationRun or RemediationPlan; recovery operations link by `cleanup_of` per the journal migration contract | 5 |
| Denied-namespace misreporting | an RBAC-denied scan reports a clean empty scan | honest degraded reporting (fixed as part of the read-surface backing conversion) | continuous |

`PYTHONPATH=tools uv run python -m dualrun gate` reports each slice's migration verdict.

## Phases

1. **Freeze (complete).** Contracts frozen under `tests/dualrun/contracts/`;
   behaviors classified; harness operational with all scenarios reporting `unmigrated`.
2. **Conversion (wave 3).** Validation families convert one slice at a time in
   sequence order. The legacy path stays in the tree while its slice is under conversion; the
   dual-run harness must report `match` on the slice's contract-class fixtures before the next
   slice starts. Removal-class fixtures are expected to diverge already here where the typed
   path cannot produce the unsafe effect.
3. **Re-routing (wave 5).** generate/apply/revert stop emitting and
   applying free-form YAML. Old YAML definitions receive migration diagnostics — a report of
   what the definition must become — never an execution fallback.
4. **Removal (wave 5).** Legacy shell/script execution, kubectl subprocesses,
   generated-YAML application and direct mutation entry points are removed or permanently
   disabled. The entry-point enumeration test proves every mutation entry point now
   creates a ValidationRun or RemediationPlan. Repository-wide negative tests prove no
   supported request can execute a recipe-supplied shell fragment or bypass the operator
   lifecycle. The removal change lists each removed test.
5. **Final gate.** The harness re-runs on every migrated slice; frozen contracts
   confirmed; rollback rehearsed. Only after the final gate passes may the baseline fixtures
   themselves be retired — until then they are load-bearing migration evidence.

## Communication

The removal wave ships a release note naming every removed surface, its replacement, and the migration
diagnostic users of old YAML definitions receive. No removal ships in a release whose notes do
not name it.

## What is never deprecated

- The Python read surface (assess, verify output contract) — retained, contract-frozen.
- Dynatrace enrichment and provider adapters — retained per the boundary decision.
- The operation journal contract — migrated per `journal-migration.md`, never discarded.
- The baseline fixtures — retained until the final gate passes.
