# Provider comparison methodology

## Scope

This run uses offline fixtures from `tests/fixtures/`. No live Dynatrace tenant is queried.

## Modes

Each scenario runs in three modes over the same inputs:

- `dynatrace-only`: Dynatrace reads and observations with source `dynatrace`.
- `open-source-only`: observations from every other source. Reads are excluded.
- `combined`: both sets.

Fixture records with a non-Dynatrace source count as open-source observations.

## Metrics

- Evidence completeness: share of ground-truth claims with at least one observation whose coverage is not `UNAVAILABLE`.
- Correlation precision: reported claim pairs in the ground truth, over reported pairs.
- Correlation recall: reported claim pairs in the ground truth, over ground-truth pairs.
- False-certainty rate: observations asserting `PRESENT` or `ABSENT` where the ground truth is `UNKNOWN`, over all observations.
- Latency: monotonic clock around the assessment call, in milliseconds.
- Query count and volume: one fixture read per run in the Dynatrace modes. Volume is fixture bytes, not wire bytes.
- Tool calls and interventions: 0, labelled `not applicable (scripted)`.

A zero denominator scores 0.0.

## Sample size

`N` is the trial count per scenario and mode. Each row records `n`.

## Limits

Per-mode limits live in `amendments.yaml` and are copied into every result row.

## Claim wording

A result may state the fixture outcome for the listed scenarios only. Do not generalise to live tenants or to other fixtures.
