# Migration sequence, dual-run harness and rollback point

The operator migration converts the Python validation and mutation surfaces to the Go operator
path one vertical slice at a time. This document fixes the slice order, the frozen comparison
contracts, the dual-run harness that proves each conversion, and the rollback point. The
declarative form of the slice order lives in `tests/dualrun/slices.yaml`; the registry tests in
`tests/dualrun/test_registry.py` enforce the order, the per-slice contract tests and complete
baseline fixture coverage.

## Invariants

- No big-bang rewrite. One slice converts at a time and is proven before the next starts.
- No silent behavior change. Every conversion is compared against the legacy path field by
  field; a difference is either a deliberate, documented divergence or a defect.
- The baseline fixtures (`tests/baseline/`) are retained until the final gate passes, per the
  deprecation plan. They are the harness input, not a casualty of the migration.
- Unsafe legacy behaviors are removed, not ported. The harness proves removal by reporting
  divergence where the Go path never produces the legacy effect at all.

## Frozen comparison contracts

Three machine-readable contracts pin the comparison surface. Each is versioned, derived from
live code and checked for drift; an intentional contract change is exactly one deliberate
snapshot bump, never a silent edit. Snapshots live under `tests/dualrun/contracts/`:

| Contract | Snapshot | What it pins |
| --- | --- | --- |
| CRD/API schemas | `crd/v1/manifest.json` plus `crd/v1/bases/` copies | name and SHA-256 of every generated CRD in `controller/config/crd/bases/` |
| CLI/MCP output | `cli/v1/cli-contract.json` plus `cli/v1/golden/<scenario>.json` | the Click command surface (root-group params under the collision-free `group` key plus per-command options, flags, defaults — non-primitive defaults pinned as bounded deterministic representations — and types) derived from the live command tree, the MCP tool surface (names, descriptions, input schemas) derived from the live server registrations, and a golden capture of every baseline scenario |
| Dynatrace provider | `dynatrace/v1/dynatrace-provider.json` | evidence-kind vocabularies, health and coverage enums, capability negotiation semantics, enrichment protocol surface |

Commands:

```bash
PYTHONPATH=tools uv run python -m dualrun check    # re-derive and compare; exit 1 on drift
PYTHONPATH=tools uv run python -m dualrun freeze   # deliberate snapshot bump
PYTHONPATH=tools uv run python -m dualrun gate     # per-slice migration verdicts; exit 1 unless all pass
```

Drift detection is byte- and structure-exact. The CRD check reports schemas added, removed or
changed by hash. The CLI/MCP check compares the derived command and tool surfaces and re-runs
every golden. The Dynatrace check compares the provider vocabularies and negotiation behavior.
A drift failure means the contract changed without a deliberate freeze; the migration gate
treats that as a silent behavior change.

## Dual-run harness

The harness (`tools/dualrun/`, tests in `tests/dualrun/`) runs each baseline fixture scenario
through the legacy Python path and the Go path and reports differences by field.

- **Observation model.** Every observable surface of a scenario is captured: invocation
  arguments, exit codes, stdout, stderr, written files, the parsed operation journal, recorded
  Kubernetes API calls and transport-level errors. UUIDs and RFC3339 timestamps normalize to
  placeholders before comparison; everything else is byte-exact.
- **Diff semantics.** Typed field-level diffs: `value`, `type`, `missing_in_go`,
  `missing_in_legacy`, `ordering`. Missing keys are distinct from explicit null; bool is
  distinct from int; a reordered list with equal membership is exactly one `ordering` diff.
  The engine is proven non-vacuously on synthetic pairs in `tests/dualrun/test_diff_engine.py`.
- **Statuses.** `match` (no diffs), `divergent` (typed diffs), `unmigrated` (no Go
  implementation registered for the slice — the difference report while conversion is
  pending), `error` (the harness itself failed; never reported as a migration result).
- **Scenario binding.** `tests/dualrun/fixtures/scenarios.yaml` binds all 20 baseline
  test cases declaratively; the registry tests fail if baseline coverage drifts.

```bash
PYTHONPATH=tools uv run python -m dualrun run      # execute the dual run, print the JSON report
PYTHONPATH=tools uv run python -m dualrun gate     # per-slice migration verdicts; exit 1 unless all pass
```

Current state: all 20 scenarios report `unmigrated`, because no Go implementation exists yet.
That is the correct baseline reading, not a harness failure.

`gate` judges each slice in `tests/dualrun/slices.yaml` as `pass` or `blocked` and prints the
verdicts as JSON. A slice passes only when it names a Go driver and all five evidence kinds hold:
`golden-match`, `dynatrace-contract`, `cr-contract`, `failure-injection` and `resource-benchmark`.
The command exits 1 when any slice is not `pass`. Every slice is `blocked` today because no slice
sets `go_driver`. The `failure-injection` and `resource-benchmark` evidence is hard-coded to false
until their sources exist. Details are in `docs/release/migration-gate-report.md`.

## The migration sequence

Order is dependency order. Validation families convert first because they exercise the recipe
execution spine without touching the mutation path; execution paths convert after the families
they depend on; retained surfaces never convert and are guarded by the frozen contracts. Each
slice names its contract tests; the full declarative text is `tests/dualrun/slices.yaml`.

| # | Slice | Disposition | Wave | Depends on |
| --- | --- | --- | --- | --- |
| 1 | missing-resource-limits | migrate | 3 | — |
| 2 | host-namespace-sharing | migrate | 3 | 1 |
| 3 | missing-network-policies | migrate | 3 | 2 |
| 4 | dangerous-capabilities | migrate | 3 | 3 |
| 5 | privileged-containers | migrate | 3 | 4 |
| 6 | rbac-abuse | migrate | 3/4 (inventory decision) | 5 |
| 7 | remediation-flow | migrate | 5 | 3 |
| 8 | mutation-exec-path | migrate | 5 | 7 |
| 9 | mcp-mutation-surface | migrate | 5 | 8 |
| 10 | cli-read-surface | retain | continuous (final gate) | — |
| 11 | dynatrace-enrichment | retain | continuous (final gate) | — |

Rationale per ordering decision:

1. **missing-resource-limits** — pure API-first assessment, no probe needed. Converts first
   and proves the recipe execution spine end to end. Contract tests: the dual-run comparison,
   `test_verify_reports_the_selected_namespaces_pod_and_policy_status`,
   `test_assess_reports_findings_on_stdout_and_banner_on_stderr`,
   operation-registry conformance suite, the reconciler envtest suite.
2. **host-namespace-sharing** — same pure-API execution path, so it follows immediately.
3. **missing-network-policies** — first family needing a purpose-built probe (fixed
   connectivity), so it waits for the probe supply chain proof of the first two.
4. **dangerous-capabilities** — capability-specific synthetic probes; one minimal check per
   capability, no shell access.
5. **privileged-containers** — highest-risk probe (isolated boundary probe that never returns
   host file contents), so it converts last among the named families.
6. **rbac-abuse** — the sixth inventoried family, outside the conversion-wave minimum of five; RBAC
   remediation is a separate authorization domain.
7. **remediation-flow** — generate/apply/revert become RemediationPlan creation plus status
   reads instead of free-form YAML emission and direct application. Behaviors the baseline
   marks as unsafe diverge by design; the compatibility matrix records which.
8. **mutation-exec-path** — direct kubectl rollback subprocesses and in-pod shell execution
   are removed, not ported. The harness end state is divergence: the Go path never spawns the
   process.
9. **mcp-mutation-surface** — MCP tools expose ValidationRun plan/create/get/watch/
   suspend/cancel with all mutation inside the operator. No baseline fixture covers MCP; the
   slice enters the harness when its fixtures land.
10. **cli-read-surface** — assess and verify stay in Python. Detection backing converts to
    recipes underneath; the output contract is frozen.
11. **dynatrace-enrichment** — stays in Python by the boundary decision, guarded by
    the frozen dynatrace-provider contract.

The conversion wave converts the validation families off free-form Bash; the removal wave then removes the legacy
execution path — shell fragments, direct kubectl subprocesses, generated-YAML application and
direct mutation entry points — routing every mutation through ValidationRun or RemediationPlan
creation/status with migration diagnostics for old YAML definitions, never an execution
fallback.

## Rollback point and procedure

The rollback anchor is the annotated tag `rollback/pre-operator-release`, pointing at commit
`535a0c7` — the commit released as v0.4.5, the last release before operator/Go artifacts
entered the mainline (first first-parent commit carrying them: `6797c4f`, 2026-12-15). The
pre-existing lightweight tag `rollback/pre-operator` already pointed at this commit and is
left untouched; the annotated twin carries the audit metadata the rollback procedure requires.

Verification procedure:

1. `git worktree add <path> rollback/pre-operator-release` (or checkout `535a0c7`).
2. Overlay the baseline fixtures **as frozen at their introduction** — commit
   `aafbc57` (tag `rollback/cli-baseline`, 2026-12-08) — because the tagged tree predates the
   baseline suite: `git checkout aafbc57 -- tests/baseline`.
3. `uv sync && uv run pytest tests/baseline` — verified 20/20 passing.

**Known limitation, stated plainly:** the *current evolved* baseline does not run at the
rollback commit. The baseline suite grew with the post-operator-start journal API
(`begin_run`, `record_intent`, `record_applied`), so overlaying today's `tests/baseline` onto
`535a0c7` fails at collection with an ImportError — before a single test executes. This means
no commit can simultaneously be the last pre-operator release and pass the evolved current
baseline; the rollback verification uses the fixtures as frozen at their introduction, and any
decision to re-anchor the rollback point is a lead-level call, not a slice-level one.

Rollback drill (executed at the final gate, not here): deploy the tagged release, confirm the
baseline fixtures pass per the procedure above, confirm operator CRDs are absent or inert, and
record the drill in the migration gate report.
