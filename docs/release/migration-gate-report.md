# Migration gate report

The migration gate judges each slice in `tests/dualrun/slices.yaml` as `pass` or `blocked`.
Run it with:

```bash
PYTHONPATH=tools uv run python -m dualrun gate
```

The command prints the verdicts as JSON, in registry order. It exits 1 when any slice is not `pass`.

## What the gate checks

A slice passes only when both conditions hold:

- The slice names a Go driver (`go_driver`).
- All five evidence kinds hold.

A slice without a Go driver is `blocked` with reason `no Go implementation`. A slice with a Go
driver is `blocked` with reason `missing evidence: <kinds>`, listing every kind that does not hold.

## Evidence kinds

| Kind | Source |
| --- | --- |
| `golden-match` | Every dual-run result for the slice has status `match`. |
| `dynatrace-contract` | The `dynatrace-provider` contract check reports no drift. |
| `cr-contract` | The `crd-api` contract check reports no drift. |
| `failure-injection` | Hard-coded to false. No source exists yet. |
| `resource-benchmark` | Hard-coded to false. No source exists yet. |

## Current state

Every slice is `blocked` today. No slice sets `go_driver` in `tests/dualrun/slices.yaml`.
The 11 slices are the migration sequence in `docs/architecture/migration-sequence.md`.
