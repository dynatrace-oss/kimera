---
title: Noise budget
description: "How the MCP noise_budget argument admits or refuses techniques, with exact budget values and refusal shape."
audience: "Agent operators and reviewers interpreting MCP technique admission"
prerequisites:
  - "Technique model"
risk: "None; this is a conceptual page"
expected_result: "The reader can choose a valid noise budget and distinguish refusal from a technique result"
cleanup: "No cleanup applies"
---

The `noise_budget` argument of the MCP `attempt_technique` tool refuses a technique whose registry noise label exceeds the budget. It defaults to `aggressive`, which refuses nothing.
<!-- source: src/kimera/mcp/server.py:165-167; src/kimera/mcp/tools/technique.py:42-67 -->

## Budgets

| Budget | Registry noise levels admitted | Extra rule |
|---|---|---|
| `stealth` | `very-low` | None |
| `cautious` | `very-low`, `low`, `medium` | Refuses every `exec`-mode technique |
| `aggressive` | All | None |
| Any other value | None | Refuses every registered technique |
<!-- source: src/kimera/mcp/tools/technique.py:60-78 (noise filter; unknown budget maps to an empty allow-list) -->
<!-- source: src/kimera/mcp/tools/technique.py:79-88 (cautious refuses technique.mode == "exec") -->

The filter reads the `noise` field of the technique's entry in `config/techniques/registry.yaml`. It does not look at the phase. An entry without `noise` counts as `medium` because registry loading normalizes the missing field before the filter reads it.
<!-- source: src/kimera/mcp/tools/technique.py:65-66; src/kimera/core/technique_registry.py:93-97 -->
<!-- source: src/kimera/core/technique_registry.py:93-97 -->

## `stealth` is not reconnaissance only

The tool docstring and the server instructions describe `stealth` as reconnaissance only. The code admits every `very-low` technique, whatever its phase. With the shipped registry that is `R1`, `R8`, `S5`, `S6`, `S7`, `V1` and `V3`. Five of these are defense-validation techniques. Reconnaissance techniques labelled `low` (`R2` to `R7`, `R9`, `R10`) are refused.
<!-- source: src/kimera/mcp/server.py:179-182 (tool docstring) -->
<!-- source: src/kimera/config/techniques/registry.yaml (noise per entry; very-low: R1, R8, S5, S6, S7, V1, V3) -->

## Refusals

A refused technique never reaches the engine. The tool returns a dictionary with `technique_id`, `blocked_by: noise_budget`, `noise_budget` and a `summary`. A noise-level refusal also carries `technique_noise`; the cautious-mode refusal of an `exec` technique does not. None of the [`TechniqueResult` fields](/kimera/explanation/outcomes/) are present.
<!-- source: src/kimera/mcp/tools/technique.py:67-88 -->

The budget is checked before `dry_run`, so a refused technique is refused in a dry run too.
<!-- source: src/kimera/mcp/tools/technique.py:60-107 (budget check precedes execute_technique) -->

An unknown technique ID skips the budget check. The engine then returns a result whose evidence says the technique is not in the registry.
<!-- source: src/kimera/mcp/tools/technique.py:61-62; src/kimera/core/technique_engine.py:46-55 -->

## What the budget does not do

The noise label is a static annotation in the registry. Kimera measures no detection signal when it applies the budget, and the budget does not change what an admitted technique does. The CLI has no equivalent option. The [safety model](/kimera/explanation/safety-model/) covers the controls that do limit execution.
<!-- source: src/kimera/config/techniques/registry.yaml; src/kimera/mcp/tools/technique.py:99-107 (admitted technique runs unchanged) -->
<!-- source: src/kimera/cli/technique.py:65-81 (no budget option) -->
