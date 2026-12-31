---
title: Validation recipe library
description: The executable technique catalog, offline validation recipe contract and API-only validation recipe objects.
audience: Operators and contributors selecting or authoring a validation recipe
prerequisites:
  - Technique model and Architecture
risk: Varies by recipe family; Python techniques can mutate, while offline recipe validation performs no cluster operation
expected_result: The reader can distinguish executable techniques, offline recipe validation and non-executing CRD recipe objects
cleanup: No cleanup applies to this reference page; executable recipe procedures name their own cleanup
---

The word recipe covers three different artifacts in the current tree. They are not interchangeable.

## Executable Python techniques

The shipped Python application executes YAML-defined techniques from `src/kimera/config/techniques/`. The generated [technique catalog](/kimera/reference/techniques/) lists the 40 enabled techniques, their ATT&CK mappings, noise labels and execution modes.

The task entries are:

- [Authorized lab validation](/kimera/how-to/authorized-lab-validation/) for one explicitly scoped mutating validation.
- [Admission controls](/kimera/how-to/admission-controls/) and [network segmentation](/kimera/how-to/network-segmentation/) for defense-validation tasks.
- [Write a technique](/kimera/how-to/write-a-technique/) for the authoring procedure.

## Offline Go recipe contract

The Go package `controller/recipe` validates a read-only `validation-recipe/v1` document and one concrete `assessment-plan/v1` document in memory. It rejects unknown fields, unsupported operations, malformed budgets, provider query text and a plan outside the recipe selector. It returns SHA-256 digests for both documents. Validation does not contact a cluster and grants no permission.

The provider-free fixture at `controller/recipe/testdata/provider-free.json` is the canonical example. It expects recipe digest `9786146239cf6d5db22c31edaea5108f3667a606d79e91494a873f3ff09e209b` and plan digest `2975e534adb6ad2e9916399bc4205dcfe250271e8abf65fe0c8c3121af54d016`.

This validator is experimental in the integration tree. It is a library contract, not an operator workflow. The design details are in the [recipe contract deep dive](https://github.com/dynatrace-oss/kimera/blob/main/docs/architecture/recipe-contract.md).

## Kubernetes ValidationRecipe objects

The integration tree also contains CRD schemas and sample manifests for `ValidationRecipe`. The samples near the code are:

- `controller/config/samples/validationrecipe-v1.yaml` — a read-only namespace assessment shape.
- `controller/config/samples/validationrecipe-v2.yaml` — a bounded mutating shape with operation and budget fields.

The Go operator reconciles these manifests in the kind harness only. The offline validator currently accepts only the read-only `validation-recipe/v1` document contract; the v2 CRD shape is schema material for the planned typed execution lifecycle, not a supported execution request.

The three samples below share the `validation-recipe/v2` version, target the namespace `unguard` and set `risk: read_only`.

### Privileged container sample

`validationrecipe-privileged-container.yaml` names the object `assess-namespace-privileged-container`. Its operation type is `admission_dry_run`, with the parameter `case_id` set to `privileged-container`. Its expected signals are `namespace_assessed` and `workload_observed`.

### Dangerous capabilities sample

`validationrecipe-dangerous-capabilities.yaml` names the object `assess-namespace-dangerous-capabilities`. Its operation type is `admission_dry_run`, with the parameter `case_id` set to `dangerous-capabilities`. Its expected signals are `namespace_assessed` and `workload_observed`.

### NetworkPolicy inventory sample

`validationrecipe-networkpolicy.yaml` names the object `assess-namespace-networkpolicy-inventory`. Its operation type is `assess_namespace`, with no parameters. Its expected signals are `namespace_assessed` and `workload_observed`.

## Status boundaries

| Recipe artifact | Status | Execution surface |
|---|---|---|
| Python technique YAML and registry | Shipped in the published package | `kimera technique` or MCP `attempt_technique` |
| Go read-only recipe validator | Experimental in this integration tree | Go library only |
| ValidationRecipe CRD samples | Experimental objects | Reconciled by the Go operator in the kind harness only |
| Typed execution registry and probe SDK | Planned | None |
