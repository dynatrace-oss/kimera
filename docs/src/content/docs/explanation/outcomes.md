---
title: Outcomes
description: "How TechniqueResult reports success, defense detection, dry run and not-attempted state, and how to read a BLOCKED summary."
audience: "Users, agent operators and reviewers interpreting technique output"
prerequisites:
  - "Technique model"
risk: "None; this is a conceptual page"
expected_result: "The reader does not mistake a blocked, dry-run or not-attempted result for a working control"
cleanup: "No cleanup applies"
---

Every executed technique returns a `TechniqueResult`. Four of its fields carry the outcome, and they are independent of each other.
<!-- source: src/kimera/core/findings.py:84-118 -->

| Field | Meaning |
|---|---|
| `success` | The technique achieved what its definition counts as success. |
| `defense_caught` | `true` when a defense blocked the technique. `null` means not checked. |
| `dry_run` | The technique ran as a preview and sent nothing to the cluster. |
| `not_attempted` | Operations the technique declares that this build cannot perform. |
<!-- source: src/kimera/core/findings.py:95,98-101,103,104-111 -->

`evidence` lists what the technique observed. `raw_output` holds the verbatim probe output, or the resolved probe script in a dry run.
<!-- source: src/kimera/core/findings.py:96,112-118; src/kimera/core/technique_engine.py:116-118 -->

## The four outcomes

- **Succeeded.** `success` is `true`. API-mode techniques set it when a list returns resources, a delete or namespace patch completes, a permission probe runs, or a defense tool is found. Exec-mode techniques set it when the probe output matches a success indicator.
  <!-- source: src/kimera/core/api_executor.py:75,95,112,192,241; src/kimera/core/technique_engine.py:137-140 -->
- **Caught.** `defense_caught` is `true`. No code path sets this field today, so every result reports `null`.
  <!-- source: src/kimera/core/findings.py:98-101 is the only definition; no assignment to defense_caught exists in src/kimera -->
- **Not attempted.** `not_attempted` is non-empty. Each entry names an operation that never ran, such as an unimplemented verb or resource.
  <!-- source: src/kimera/core/api_executor.py:56,92,107,115,117,130,167 -->
- **Dry run.** `dry_run` is `true`. The [safety model](/kimera/explanation/safety-model/) describes what a dry run sends to the cluster.
  <!-- source: src/kimera/core/technique_engine.py:57-65 -->

A refusal by the [noise budget](/kimera/explanation/noise-budget/) is none of these. It returns `blocked_by: noise_budget` and no `TechniqueResult`.
<!-- source: src/kimera/mcp/tools/technique.py:67-88 -->

## Not attempted is reported apart from blocked

`P1`, `P2`, `P3` and `DE3` declare `verb: create` for resources Kimera does not implement. Before `not_attempted` existed, these created nothing and summarised as blocked. Anyone checking detection coverage would read that as a working control.
<!-- source: CHANGELOG.md:141 ([0.3.0]) -->
<!-- source: src/kimera/core/findings.py:104-111 (field description) -->

## Reading the summary line

The summary line picks one status in this order: `SUCCESS` when `success` is true, then `NOT_ATTEMPTED` when `not_attempted` is non-empty, otherwise `BLOCKED`. It appends `caught by` only when `defense_caught` is true.
<!-- source: src/kimera/core/findings.py:120-130 -->

`BLOCKED` therefore means only that the technique did not succeed. It covers a dry run, an unknown technique ID, a missing target pod, a failed exec, a denied API call, and a defense tool that was not found. A result is evidence of a working control only when `dry_run` is false and `evidence` shows the denial.
<!-- source: src/kimera/core/technique_engine.py:46-55,99-101,121-125; src/kimera/core/api_executor.py:57-61,225-235 -->

For `S5`, `S6` and `S7`, success means the defense tool was found, whatever its version. The [defense validation page](/kimera/explanation/defense-validation/) explains how to read their evidence.
<!-- source: src/kimera/core/api_executor.py:237-262 -->
