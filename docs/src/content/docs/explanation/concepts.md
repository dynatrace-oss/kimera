---
title: Concepts
description: The invariant models behind Kimera techniques, outcomes, safety controls, validation and remediation.
audience: Users and reviewers who need the semantics behind Kimera output before following a procedure
prerequisites:
  - The Overview
risk: None; this is a conceptual index
expected_result: The reader can choose the concept page that defines the term or guarantee being interpreted
cleanup: No cleanup applies
---

Kimera's concept pages define invariants and trade-offs. They are not command sequences. A result is meaningful only when the reader knows which entry point produced it, whether the run was live or a preview, what the operation wrote, and whether cleanup was verified.

## Execution and evidence

- [Technique model](/kimera/explanation/technique-model/): how YAML definitions, registry entries, execution modes, probes and evidence markers fit together.
- [Outcomes](/kimera/explanation/outcomes/): why success, defense detection, dry run and not-attempted state remain separate.
- [Noise budget](/kimera/explanation/noise-budget/): how the MCP filter admits or refuses techniques without measuring detection noise.

## Safety and validation

- [Safety model](/kimera/explanation/safety-model/): the limits of dry run, server-side dry-run, probe deadlines, journals, service-account scope and parameter handling.
- [Defense validation](/kimera/explanation/defense-validation/): what admission, NetworkPolicy and RBAC validation can prove and what it cannot prove.
- [Environment guard](/kimera/explanation/environment-guard/): the experimental authorization boundary for exact environment identity, signed approval, budgets and verified cleanup.

## Change scope

- [Remediation scope](/kimera/explanation/remediation-scope/): how generated NetworkPolicy remediation is targeted, what deterministic correction preserves, and why external dependencies must be declared.
- [Threat model](/kimera/explanation/threat-model/): actors, trust boundaries, mitigations and residual risks.
- [Architecture](/kimera/explanation/architecture/): the shipped Python application, experimental Kubernetes API surface and experimental operator boundary.
