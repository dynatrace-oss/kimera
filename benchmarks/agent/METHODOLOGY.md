# Agent evaluation methodology

Status: draft. Three decisions are open: the model id, N per task, and the cost limit.

## Model

Model id: `[UNVERIFIED]`. Set it on the command line with `--model`. Verify the id in-session before the first run.

## Tasks

Each task id names a scenario in `benchmarks/deterministic/scenarios.yaml`. The task list lives in `tasks.yaml`.

## Trials

N per task: open decision. Each trial writes one new JSON file, named `<task-id>-<index>.json`. The runner never overwrites a trial file. `--max-trials` refuses a run before any model call when the plan exceeds the cap.

## Interventions

The automated driver records 0 interventions. The runner has no step for a human intervention.

## Failures

Failed trials are kept. Failures are API errors, tool error replies, an exhausted turn budget, and a failed success check.

## Wording

A claim states its wording level. Each level needs a minimum trial count:

| Wording | Minimum n |
|---|---|
| observed | 1 |
| most | 10 |
| always | 20 |

These values match `MIN_N` in `benchmarks/agent/claims.py`. They await approval.

## Claims

`claims.yaml` holds the claims. Each claim lists its trial ids, n, and failure cases. Zero failures are stated as an empty list.
