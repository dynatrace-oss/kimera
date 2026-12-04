---
title: Noise budget
description: How the noise_budget argument of the MCP attempt_technique tool admits or refuses techniques, exactly as the code filters them.
---

The `noise_budget` argument of the MCP `attempt_technique` tool refuses a technique whose registry noise label exceeds the budget. It defaults to `aggressive`, which refuses nothing.
<!-- source: src/kimera/mcp/server.py:177,218-246 -->

## Budgets

| Budget | Registry noise levels admitted | Extra rule |
|---|---|---|
| `stealth` | `very-low` | None |
| `cautious` | `very-low`, `low`, `medium` | Refuses every `exec`-mode technique |
| `aggressive` | All | None |
| Any other value | None | Refuses every technique |
<!-- source: src/kimera/mcp/server.py:220-236 (noise filter; unknown budget maps to an empty allow-list) -->
<!-- source: src/kimera/mcp/server.py:237-246 (cautious refuses technique.mode == "exec") -->

The filter reads the `noise` field of the technique's entry in `config/techniques/registry.yaml`. It does not look at the phase. An entry without `noise` counts as `medium`.
<!-- source: src/kimera/mcp/server.py:223-224 -->
<!-- source: src/kimera/core/technique_registry.py:93-97 -->

## `stealth` is not reconnaissance only

The tool docstring and the server instructions describe `stealth` as reconnaissance only. The code admits every `very-low` technique, whatever its phase. With the shipped registry that is `R1`, `R8`, `S5`, `S6`, `S7`, `V1` and `V3`. Five of these are defense-validation techniques. Reconnaissance techniques labelled `low` (`R2` to `R7`, `R9`, `R10`) are refused.
<!-- source: src/kimera/mcp/server.py:63,191 (docstring and instructions) -->
<!-- source: src/kimera/config/techniques/registry.yaml (noise per entry; very-low: R1, R8, S5, S6, S7, V1, V3) -->

## Refusals

A refused technique never reaches the engine. The tool returns a dictionary with `technique_id`, `blocked_by: noise_budget`, `noise_budget` and a `summary`. A noise refusal also carries `technique_noise`. None of the [`TechniqueResult` fields](/kimera/concepts/outcomes/) are present.
<!-- source: src/kimera/mcp/server.py:226-246 -->

The budget is checked before `dry_run`, so a refused technique is refused in a dry run too.
<!-- source: src/kimera/mcp/server.py:218-254 (budget check precedes execute_technique) -->

An unknown technique ID skips the budget check. The engine then returns a result whose evidence says the technique is not in the registry.
<!-- source: src/kimera/mcp/server.py:219-220; src/kimera/core/technique_engine.py:46-55 -->

## What the budget does not do

The noise label is a static annotation in the registry. Kimera measures no detection signal when it applies the budget, and the budget does not change what an admitted technique does. The CLI has no equivalent option. The [safety model](/kimera/concepts/safety-model/) covers the controls that do limit execution.
<!-- source: src/kimera/config/techniques/registry.yaml; src/kimera/mcp/server.py:248-254 (admitted technique runs unchanged) -->
<!-- source: src/kimera/cli/technique.py:63-79 (no budget option) -->
