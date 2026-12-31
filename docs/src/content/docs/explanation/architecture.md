---
title: Architecture
description: The shipped Python application, experimental validation and evidence APIs, and the experimental Go operator boundary.
audience: Operators, contributors and reviewers who need the execution boundary before trusting a capability claim
prerequisites:
  - The Overview or basic familiarity with Kubernetes controllers and MCP
risk: None; this is a conceptual architecture page
expected_result: The reader can distinguish shipped, experimental and planned components and locate the owning source tree
cleanup: No cleanup applies
---

The published Kimera application is a Python application with Kubernetes clients, MCP tools and technique execution. This integration tree adds experimental Python evidence-analysis libraries, Go API types, generated CRDs, validation libraries, approval verification and issuing code, and a Go operator with a run reconciler. The operator is unreleased and runs only in the kind harness.

:::caution
Shipped commands named here, including `kimera validate-control`, can create probe pods or other authorized test effects. Cluster execution remains subject to the [authorized-use rules](/kimera/explanation/authorized-use/).
:::

![Kimera architecture: the shipped Python application talks to Kubernetes and evidence providers. Experimental CRD APIs, a Go run reconciler, an approval issuer library and sandboxed runner Jobs exist in the repository. The approval service is planned and dashed.](../../../assets/diagrams/architecture-thumbnail.svg)

## Status boundary

| Component | Status | Current execution surface |
|---|---|---|
| Python CLI and MCP server | Shipped in the published package | `kimera`, `kimera-mcp` |
| Python technique engine and 40-technique registry | Shipped in the published package | `kimera technique`, MCP `attempt_technique` |
| CIS workload assessment and defense validators | Shipped in the published package | `kimera assess`, `kimera validate-control`, MCP tools |
| LLM remediation generation and Dynatrace enrichment | Shipped in the published package with optional extras | `kimera generate`, `kimera query` |
| Python environment guard and signed artifact verification | Experimental in this integration tree | CLI/MCP composition through operator-controlled environment and options |
| Evidence readers, evidence graph and remediation proposal models | Experimental in this integration tree | Python libraries and `kimera-evidence-mcp` source entry point |
| Validation, remediation and evidence CRD schemas | Experimental in this integration tree | Generated YAML and API validation harnesses only |
| Go approval verifier, approval issuer library and recipe validator | Experimental in this integration tree | Go libraries only |
| Go operator manager and run reconciler | Experimental in this integration tree | Unreleased, exercised by the kind harness |
| Go plan reconciler | Experimental in this integration tree | Library with no caller in the manager yet |
| Sandboxed runner Jobs and probe runner | Experimental in this integration tree | Created by the operator in the kind harness |
| Approval service | Planned | None |
| Typed execution registry and probe SDK | Planned | None |

## Python application

The Python package under `src/kimera/` has three user-facing entry points in this tree:

- `kimera` is the Click CLI for assessment, exploit demonstration, validation, remediation generation, rollback and recovery.
- `kimera-mcp` is the MCP server for technique, assessment, enumeration, validation and remediation tools.
- `kimera-evidence-mcp` is an integration-tree experimental reader for one operator-selected saved assessment. It is absent from the published PyPI 0.4.6 wheel.

The shared service layer loads technique YAML, enumerates Kubernetes resources, runs techniques, evaluates controls and selects model or provider backends. `container/` contains the Kubernetes implementation, validators, exploit classes, remediation code, environment guard, mutation writers and provider adapters.

## Kubernetes and Go control-plane surface

The `controller/` module contains Go API types for validation, remediation and evidence objects, generated CRDs, the recipe contract validator, approval receipt verifier, approval issuer library, plan and run reconcilers, sandboxed runner and probe runner, and API compatibility harnesses. These packages are unreleased. The manager wires the run reconciler and the kind harness exercises it. The plan reconciler has no caller outside its package yet.

The Kubernetes CR API is the primary boundary of the target design. Python submits scoped requests and evidence, an approval service issues signed approval, and the Go operator verifies approval, enforces scope and budgets, creates bounded runner Jobs, records receipts and verifies cleanup. The operator side is experimental. The Python submission path and the approval service are planned.

## Evidence and provider boundary

Published Dynatrace support enriches remediation prompts and executes provider-native queries through the Python CLI. The integration tree adds offline or bounded library readers for Trivy, KEV, EPSS, Tetragon, Kubescape and Falco evidence, plus Dynatrace entity resolution and evidence reads. These adapters preserve provenance and coverage gaps. They do not make provider evidence authoritative proof of exploitability.

Passive `ProviderBinding` and `EvidenceBundle` CRDs project external evidence references and digests. They do not store manifest content, verify external signatures, fetch provider data or reconcile provider state.

## Safety consequence

The Python application can still mutate a cluster directly under its configured credentials. The environment guard reduces wrong-environment and unaccounted mutation risk when explicitly enabled, but it does not turn Python into the planned side-effect authority. The [Threat model](/kimera/explanation/threat-model/) states the residual boundary, and [Environment guard](/kimera/explanation/environment-guard/) states the experimental contract.
