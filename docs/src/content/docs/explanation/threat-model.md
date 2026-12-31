---
title: Threat model
description: Actors, trust boundaries, security controls and residual risks for the Python application and planned operator design.
audience: Security reviewers, operators and contributors evaluating Kimera's trust boundaries
prerequisites:
  - Authorized use and Architecture
risk: None; this is a conceptual threat-model summary
expected_result: The reader can distinguish current controls, experimental controls, residual risks and planned operator controls
cleanup: No cleanup applies
---

Kimera handles Kubernetes credentials, workload state, provider evidence, model output and attack techniques. Caller input, workload content, provider records and model responses carry data, not authority. Kubernetes authenticates only the Kubernetes client identity; MCP tool arguments do not authenticate a remote operator or authorize a target.

## Actors and assets

Callers include CLI users, automation and MCP clients. Operators control configuration, credentials, environment profiles and any approval artifacts. Protected assets include credentials and signing keys, workload availability, authorized scope, reports, evidence, recovery records and approval replay state.

The full model in the security deep dive describes five boundaries: caller to Python, Python to Kubernetes, Python to providers and models, Python to stored artifacts, and the future caller/approver path through Go to Kubernetes and evidence storage.

## Current controls

The shipped Python application shares a local policy decision between CLI and MCP entry points. The policy admits one read-only namespace assessment shape and five mutation families. Unknown operations, unknown fields, invalid namespaces and non-positive budgets fail closed before the first mutating API call. Execution-only effects such as pod exec are classified but not yet governed as typed operations.

The MCP server has no authentication. Over stdio, the invoking client controls the process. Over HTTP, any client that reaches the endpoint can call every tool. Technique parameters are substituted into shell probes without validation or quoting. These are central residual risks, not peripheral caveats.

## Experimental environment guard

The integration-tree environment guard binds persisted mutations and server-side dry-run requests to exact cluster and namespace identity, explicit credentials, caller predicates, mutation families, deadlines, budgets, Dynatrace tenant freshness and local owner-only state. A profile can additionally require a signed Ed25519 approval artifact tied to the profile digest, live caller, family ceiling, operation ceiling, validity window and unconsumed nonce.

Approval is never sufficient by itself. It does not replace RBAC, mutation policy or another guard precondition. It also does not authenticate remote MCP callers.

## Cleanup and evidence limits

Guarded cleanup uses typed journal intent, object identity, a baseline, measurements and lock removal after verification. External drift blocks closure. Missing or inconsistent local state requires manual recovery. Consumed nonces are local authoritative state, so loss or inconsistent copying leaves a bounded replay residual during an artifact's validity window.

Evidence records and remediation proposals are inputs for review. They do not authenticate a producer, prove exploitability or prove that cleanup completed.

## Planned side-effect authority

The Go operator is the planned side-effect authority. It is not shipped. In the target design it verifies authenticated approval, consumes nonce state durably, enforces target, scope, budget and deadline before every effect, runs bounded runner Jobs and records effect and cleanup receipts. The current integration tree contains CRD schemas and verifier libraries, not a reconciling operator.

The authoritative deep dive is the [security threat model](https://github.com/dynatrace-oss/kimera/blob/main/docs/security/threat-model.md). The operational guard contract is the [environment guard runbook](https://github.com/dynatrace-oss/kimera/blob/main/docs/security/environment-guard-runbook.md).
