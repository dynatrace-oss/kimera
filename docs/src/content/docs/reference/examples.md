---
title: Examples
description: Execution state and ownership boundaries for examples stored near the code.
audience: Users and contributors deciding whether a repository example is runnable
prerequisites:
  - Authorized use
risk: None; this reference performs no operation
expected_result: The reader can distinguish runnable-after-substitution, illustrative, API-only and currently invalid examples
cleanup: No cleanup applies to this reference page; each executable example names its own cluster cleanup
---

Examples live under `examples/` and `controller/config/samples/`. This page records their checked state.

## Python examples

| Example | Checked state |
|---|---|
| `examples/basic_usage.py` | Runnable after substitution in an authorized cluster. It requires a reachable deployment name and real Kubernetes credentials. It is not a fixture-tested quickstart. |
| `examples/environment-profile.yaml` | Illustrative only. UUIDs, paths, key material, entity identifiers and Dynatrace origin are synthetic placeholders. |
| `examples/README.md` | Corrected. It states Python 3.11 or later and installs with `uv sync`. |

## Evidence API examples

| Example | Checked state |
|---|---|
| `examples/evidence-api/providerbinding.yaml` | Structurally valid against the generated CRD schema when checked with `jsonschema`; still API-only because no operator reconciles it. |
| `examples/evidence-api/evidencebundle.yaml` | Invalid against the generated CRD schema: `spec` lacks required `hashes`, `providerRefs`, `redaction`, `retention` and `schemaVersions`. |

The invalid bundle is a known example defect. It is not a runnable operator workflow.

## Lifecycle API samples

`controller/config/samples/` contains schema examples for validation, approval, nonce, remediation and evidence objects. These objects are experimental API examples only. No reconciler, runner Job controller or execution lifecycle exists. The [Validation recipe library](/kimera/reference/recipe-library/) explains the difference between these objects, executable Python techniques and the offline Go recipe validator.
