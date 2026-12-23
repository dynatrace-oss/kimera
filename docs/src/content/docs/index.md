---
title: Kimera documentation
description: Task-oriented documentation for authorized Kubernetes security validation with Kimera.
audience: New users, operators, contributors and reviewers choosing the correct documentation path
prerequisites:
  - No cluster access is required to read this page
risk: None; this is a documentation index
expected_result: The reader reaches the correct tutorial, task guide, concept or reference page
cleanup: No cleanup applies
---

Kimera is a Kubernetes security validation toolkit for authorized environments. It assesses workload evidence and runs validation techniques. It executes real attack techniques when an operator enables them, so every operational path in this documentation names its risk and cleanup boundary.

## Start here

- [Overview](/kimera/explanation/overview/) states what Kimera is, what it observes and what it does not prove.
- [Getting started](/kimera/tutorials/getting-started/) is the read-only first path for a new user.
- [Installation](/kimera/how-to/install/) covers the published Python package, source installs and deployment limits.
- [Authorized use](/kimera/explanation/authorized-use/) defines the authorization boundary and the entry points that change a cluster.

## Work by task

- [Use cases](/kimera/how-to/use-cases/) routes operators to admission, segmentation, CI, Dynatrace and authorized-lab procedures.
- [Operations](/kimera/how-to/operations/) covers revert, recovery, guarded runs and cleanup verification.
- [Remediation](/kimera/how-to/remediation/) covers generation, review, application and rollback boundaries.
- [Troubleshooting](/kimera/how-to/troubleshooting/) maps common failure output to causes and fixes.

## Understand the system

- [Concepts](/kimera/explanation/concepts/) groups the technique, outcome, noise, safety, defense-validation and remediation models.
- [Architecture](/kimera/explanation/architecture/) separates the shipped Python application, experimental API surface and planned operator components.
- [Threat model](/kimera/explanation/threat-model/) summarizes actors, trust boundaries and residual risks.

## Look up details

- [Reference](/kimera/reference/) links the CLI, MCP tools, configuration, Helm values, lifecycle API, glossary and generated technique catalog.
- [Validation recipe library](/kimera/reference/recipe-library/) separates executable Python techniques from the API-only validation recipe contract.
- [Provider integrations](/kimera/reference/provider-integrations/) lists Dynatrace, Trivy, Tetragon, Kubescape, Falco, KEV and EPSS surfaces with their execution state.

:::caution
The published PyPI package and this integration tree are not identical. Pages mark integration-tree-only surfaces as experimental and absent operator components as planned. No planned capability is a valid operational step.
:::
