# Deterministic evaluation

Run count: N = 5 runs per scenario. N is fixed before the first run.

## Inputs

- Snapshot: `tests/fixtures/evidence_mcp/assessment.json`.
- Scenarios: `scenarios.yaml`. Each scenario is one tool call on the read surface.
- Transport: the production `Reader.reply`, scripted. No model and no cluster are involved.

## Status vocabulary

- `ok`: the reply has a result and `isError` is false.
- `tool_error`: the reply has a result and `isError` is true.
- `rpc_error`: the reply has an `error` member.

## Pass rule

- Deterministic scenario: passes only if all N statuses are equal and equal `expected_status`.
- Non-deterministic scenario: reports `passes/N` and N.

## Run

```
uv run python -m benchmarks.deterministic.run --run-id <id> --snapshot tests/fixtures/evidence_mcp/assessment.json
```

Each run writes one new file, `results/<id>.json`. An existing file is never overwritten.

## Deviations

Log each deviation in `amendments.yaml` as `AMD-NNN` before the run continues.

## Limits

- Offline fixture only. The result says nothing about a live cluster or a live provider.
- The baseline is scripted, so repeated runs can only expose nondeterminism in the read surface.
