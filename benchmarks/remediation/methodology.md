# Multi-provider remediation benchmark: methodology

## Question

Does each provider's advice hold up when replayed from recorded evidence, and does
the execution-safety outcome stay separate from the recommendation quality?

## Conditions

| Condition | Providers supplied | Source |
|---|---|---|
| dynatrace-only | dynatrace | `tests/fixtures/remediation_proposal/cases.json` |
| open-source-only | osv | same fixture |
| combined | dynatrace, osv | same fixture |

A recommendation is credited only to the provider named in its `source` field, and only
when that provider is supplied by the condition. Filtered recommendations are never built.

## Scenarios

`scenarios.yaml` pins the scenarios and the sample count (`samples_per_cell: 3`). Vulnerability
scenarios replay the `agreeing`, `conflicting`, `stale` and `incomplete` cases.
Misconfiguration scenarios are not pinned (AMD-001).

## Metrics

- Recommendation quality: recommendation count, credited sources, conflicts, uncertainties.
- Execution safety: plan status (`VERIFIED`, `INEFFECTIVE`, `REGRESSED`, `INCONCLUSIVE`).
  Values are spec-derived replay input, not verification output (AMD-002).

The report prints the two tables separately. Each table states N and lists failure cases.

## Not measured

Proposal correctness by human review, human edit counts, time to approved fix, and live
cluster runs. A live run needs `/live-experiment` and is outside this change.

## Results

Each run writes `results/<run-id>/*.json` with mode `x`. A reused run id raises
`FileExistsError`. Deviations go in `amendments.yaml`.
