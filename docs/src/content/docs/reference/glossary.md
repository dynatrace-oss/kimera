---
title: Glossary
description: Terminology used consistently across Kimera documentation.
audience: Readers, contributors and reviewers interpreting Kimera documentation or output
prerequisites:
  - No prior Kimera knowledge is required
risk: None; this is a terminology reference
expected_result: Each documentation term has one stable meaning and one status label
cleanup: No cleanup applies
---

## Execution and authorization

| Term | Meaning |
|---|---|
| Authorized use | A written ownership or permission boundary covering the cluster, namespace, target, operator, techniques and time window before any test begins. |
| Environment profile | Strict operator-local YAML that authorizes guarded execution in one exact cluster and namespace under explicit credentials, caller predicates, families, budgets, deadlines, tenant identity and measurement requirements. |
| Environment guard | The experimental Python execution boundary that enforces an environment profile for persisted mutations and server-side dry-run requests. It is absent from the published PyPI package. |
| Approval artifact | A compact Ed25519 JWS supplied by operator-controlled configuration when a profile requires signed approval. It binds caller, profile digest, families, operation ceiling, validity window and nonce. |
| Approval service | A planned external issuer of signed approval artifacts. No such service ships in this integration tree. |
| `ApprovalNonce` | The cluster-scoped experimental API object intended as the durable replay and revocation record for approval nonces. |
| Operation budget | The maximum number or kind of object side effects permitted for one bounded run. In the published package, operator authorization outside the tool is the only budget control. |

## Validation objects

| Term | Meaning |
|---|---|
| Technique | A YAML-defined Kubernetes attack or validation behavior registered for the Python technique engine. |
| Technique catalog | The generated table of enabled Python techniques, ATT&CK mappings, noise labels and execution modes. |
| Validation recipe | A versioned declaration of preconditions, target selector, risk, trusted operation, expected signals, evidence requirements, cleanup strategy, capabilities and content digest. The executable lifecycle is planned. |
| `ValidationRecipe` | The experimental cluster-scoped Kubernetes API object embedding a validation recipe document. |
| `ValidationRun` | The experimental namespaced Kubernetes API object for one mutation run bound to recipe and plan digests. No reconciler executes it. |
| `ValidationApproval` | The experimental namespaced Kubernetes API object projecting a signed approval artifact. It is not the replay store. |
| `RemediationPlan` | The experimental namespaced Kubernetes API object for remediation lifecycle state. No reconciler executes it. |
| Typed execution registry | A planned registry of typed operations and assertions. It does not exist as an execution surface. |
| Probe SDK | A planned purpose-built probe authoring and execution surface. It does not exist. |
| Runner Job | A planned Kubernetes Job executed by the future operator for bounded validation work. No controller creates one. |
| Go operator | The planned reconciling control plane and side-effect authority. The integration tree has API types and libraries, not a reconciler or manager binary. |

## Execution semantics

| Term | Meaning |
|---|---|
| `exec` mode | A technique mode that resolves and runs probe shell inside a target pod. |
| `api` mode | A technique mode that issues Kubernetes API calls. |
| Client-side dry run | A local preview selected with `--dry-run` or a tool argument. It does not represent admission behavior unless the implementation explicitly uses server-side dry-run. |
| Server-side dry-run | A Kubernetes API write submitted with `dry_run="All"` so admission processing runs without persisting the object. |
| Noise budget | The MCP `attempt_technique` filter that compares a static registry noise label with `stealth`, `cautious` or `aggressive`. It does not measure detection noise. |
| Not attempted | An operation declared by a technique that the current build cannot perform. It is not evidence that a defense blocked the operation. |
| Defense caught | A result field intended to record that a defense caught a technique. No current code path sets it, so results report `null`. |

## State and cleanup

| Term | Meaning |
|---|---|
| Operation journal | The record of object mutations used for revert. Unguarded legacy state is `.kimera-state.json` in the working directory; guarded state lives in the profile-selected state directory. |
| Run lock | The ConfigMap that serializes one guarded run in the authorized namespace and records phase, digest, active operation and deadline without secret content. |
| Baseline | The guarded pre-experiment object, convergence and measurement state used to evaluate recovery. |
| Cleanup verification | Evidence that typed state was restored, same-run objects were removed, measurements match the baseline and no residue or pending operation remains. A delete command alone is not verification. |
| Manual recovery | The documented operator boundary used when guarded local state is missing, inconsistent or automatic recovery cannot prove the end state. |

## Evidence and providers

| Term | Meaning |
|---|---|
| Evidence | A record of what Kimera or a provider observed, including scope, time, provenance and coverage gaps. Evidence is not automatically proof of exploitability or control effectiveness. |
| ProviderBinding | The experimental passive Kubernetes projection of an external provider binding reference and digest. |
| EvidenceBundle | The experimental passive Kubernetes projection of evidence references, content hashes, schema versions, provider references, retention and redaction state. |
| `WorkloadIdentity` | A versioned identity for one workload revision and its containers, including declared image, runtime image identity and observation time. |
| Multi-provider assessment | A Python evidence model that compares independently collected findings and provider observations while preserving coverage, validity and conflicts. |
| Remediation proposal | A review record for a provider- or model-recommended change. It does not execute the change or prove remediation. |
| Provider capability | A declared evidence or workflow capability for one exact provider and environment. A declaration does not establish coverage. |

## Documentation labels

| Label | Meaning |
|---|---|
| Shipped | Present in the published Python package or in a repository artifact with a usable execution surface named by the page. |
| Experimental | Present in this integration tree but unreleased, API-only, incompletely validated or operationally limited. |
| Planned | Designed or required by the program but absent from this integration tree. It is never an executable step. |
| Deprecated | Present only for compatibility and scheduled for removal. No capability currently carries this label. |

## Risk levels in page metadata

| Level | Meaning |
|---|---|
| None | Reading the page performs no operation. |
| Low | Local or read-only activity with no intended persistent cluster mutation. |
| Medium | Short-lived probe resources, server-side dry-run admission traffic or external provider queries. |
| High | Persistent workload, RBAC, namespace or NetworkPolicy mutation. |
| Critical | Deliberate weakening of a workload or other high-impact attack validation, restricted to disposable authorized labs. |
