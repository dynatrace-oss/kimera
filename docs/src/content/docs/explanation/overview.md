---
title: Overview
description: What Kimera assesses, validates and verifies in authorized Kubernetes environments, and what it does not prove.
audience: New users and evaluators who need the capability boundary before installing Kimera
prerequisites:
  - Basic familiarity with Kubernetes workloads, RBAC and NetworkPolicy
risk: None; this is a conceptual overview
expected_result: The reader understands Kimera's value, Kubernetes awareness, limitations and correct first documentation path
cleanup: No cleanup applies
---

Kimera is an authorized-use Kubernetes security validation toolkit. It helps operators assess evidence and run validation techniques in clusters they own or are explicitly permitted to test. Revert and cleanup verification cover only the journal or guarded-operation surface named by each procedure.

Kimera is Kubernetes-aware rather than a generic scanner. It reads workload, service account, RBAC, NetworkPolicy, admission and Secret metadata through the Kubernetes API. Several techniques execute inside a pod or change Kubernetes objects when explicitly enabled. Results therefore depend on the credentials, namespace, workload revision, admission chain, network enforcement and provider evidence visible at run time.

![Kimera validation architecture](../../../assets/diagrams/architecture-thumbnail.svg)

## What it does

- Assesses deployments against packaged CIS Kubernetes Benchmark checks and reports target, severity, detail and remediation for each finding; only the dangerous-capabilities check currently populates the `evidence` field.
- Exposes 40 ATT&CK-mapped techniques through the `kimera` CLI and an MCP server.
- Tests admission control, NetworkPolicy and RBAC behavior. Some untested network and admission checks become errors, but defense validation still has documented under-reporting and misclassification boundaries.
- Generates NetworkPolicy remediation with deterministic scope corrections and optional provider evidence.
- Integrates Dynatrace enrichment and direct provider-native queries in the published package.

## What it does not prove

- A `BLOCKED` result does not prove that a defense caught an attack. It can also mean dry run, missing target, denied access, unknown technique or absent tool.
- A missing finding does not prove that a workload is safe or that the Kubernetes API read succeeded.
- Provider evidence, KEV membership, EPSS score or an image digest match does not prove reachability or an incident.
- A delete or rollback command does not prove cleanup. Cleanup is complete only when the expected object state and residue are verified.

## Current and future boundary

The published package is a Python CLI and MCP application. This integration tree adds experimental evidence libraries, environment guard controls and Kubernetes CRD schemas. The Go operator, approval service, typed execution registry, probe SDK, MCP execution lifecycle, remediation planner and operator-managed runner Jobs remain planned. They are not operational steps in this documentation.

The [Architecture](/kimera/explanation/architecture/) page gives the full status boundary. [Authorized use](/kimera/explanation/authorized-use/) defines where Kimera may run. [Getting started](/kimera/tutorials/getting-started/) is the read-only first path.
