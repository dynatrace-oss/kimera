---
title: Safety model
description: "What dry run, server-side dry-run, probe deadlines, journals, service-account scope and parameter handling do and do not guarantee."
audience: "Operators, reviewers and agent users evaluating the safety boundary"
prerequisites:
  - "Authorized use"
risk: "None; this is a conceptual page"
expected_result: "The reader can distinguish implemented controls from residual execution and cleanup risks"
cleanup: "No cleanup applies"
---

Kimera's safety controls limit what happens by default. They do not sandbox a technique that is told to run, and they do not validate technique parameters.

:::caution
Several commands on this page change a cluster. Kimera runs only against clusters covered by the [authorized-use rules](/kimera/explanation/authorized-use/).
:::

## Dry run on the MCP server

The MCP `attempt_technique` tool defaults to `dry_run=True` and passes the value to the technique engine.
<!-- source: src/kimera/mcp/server.py:176,248-254 -->

Under dry run the engine sends nothing to the cluster. An exec-mode technique resolves its probe script and returns it in `raw_output` without running it. An API-mode technique lists the calls it would issue and issues none.
<!-- source: src/kimera/core/technique_engine.py:67-71,80-88,108-119 -->

The engine's own default is to execute. `kimera technique run` executes unless its own `--dry-run` or the global flag is given, and `kimera exploit --mode vulnerable` honors the global flag. In `demo` mode the global flag only declines the make-vulnerable step; the demonstration still executes its probe scripts in the target pod against the current configuration. The [authorized-use page](/kimera/explanation/authorized-use/) lists each entry point.
<!-- source: src/kimera/core/technique_engine.py:40 -->
<!-- source: src/kimera/cli/technique.py:100-117 -->
<!-- source: src/kimera/cli/exploit.py:88-107; src/kimera/container/make_vulnerable/probe_execution.py:153-181 -->

A dry-run result carries `dry_run: true`, but its one-line summary reads `BLOCKED`. The [outcomes page](/kimera/explanation/outcomes/) explains how to read a result.
<!-- source: src/kimera/core/findings.py:120-127 -->

## Server-side dry run for admission checks

Admission checks submit each test pod with `dry_run="All"`. The request enters the API admission chain and is never persisted; a webhook failure, timeout or earlier rejection can end that chain before later webhooks run. The [defense validation page](/kimera/explanation/defense-validation/) lists what else writes to the cluster.
<!-- source: src/kimera/container/validation/admission.py:300-306 -->

## Probe-pod deadline

Published and unguarded network-policy validation creates one fixed-name pod, `kimera-netpol-probe`, from `busybox:1.36`. It sets `activeDeadlineSeconds: 300`, runs `sleep 300`, and is limited to 10m CPU and 16Mi memory. The experimental guarded path adds a run-unique suffix. Kimera deletes the pod in a `finally` block when the tests end.
<!-- source: src/kimera/container/validation/netpol_probe.py:27-28,45-73 -->
<!-- source: src/kimera/container/validation/network_policy.py:182-184 -->

The deadline is not a TTL. If the Kimera process dies before cleanup, Kubernetes stops the containers after 300 seconds and marks the pod `Failed`. The Pod object stays until it is deleted.
<!-- source: Kubernetes API reference, PodSpec.activeDeadlineSeconds, https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/pod-v1/ -->

If a pod named `kimera-netpol-probe` already exists in the namespace, the unguarded path deletes it and creates its own.
<!-- source: src/kimera/container/validation/netpol_probe.py:79-84 -->

## Operation journal and revert

The legacy journal is `.kimera-state.json` in the current working directory. `kimera revert` run from another directory finds no legacy operations.
<!-- source: src/kimera/container/core/journal.py:27-33 -->

In unguarded execution, vulnerability injections, `kimera apply`, and `kimera generate --apply` create legacy journal records. The legacy journal records nothing from MCP `attempt_technique` or `kimera technique run`, so `kimera revert` cannot undo a technique's effects. Deleted events (`DE1`) cannot be restored by any means.
<!-- source: src/kimera/container/make_vulnerable/base.py:116; missing_network_policies.py:103; rbac_abuse.py:196 -->
<!-- source: src/kimera/cli/manage.py:183-194; src/kimera/cli/generate.py:202-218 -->
<!-- source: src/kimera/core/api_executor.py:87-96 (DE1 delete events); no journal intent call in src/kimera/mcp/server.py or src/kimera/cli/technique.py -->

`kimera revert` without an argument reconciles and reverts the pending legacy operations for the `-n` namespace. An `apply` entry is reverted by deleting NetworkPolicy objects in the namespace labelled `app.kubernetes.io/managed-by: kimera`, which can include policies from earlier Kimera runs. `kimera revert` then marks matching entries cleanup-verified; it does not delete the whole journal file. That state label is not independent read-back proof for an apply entry, and a rollback exploit can be marked cleaned after a warning that the workload still appears vulnerable.
<!-- source: src/kimera/cli/manage.py:81-128,197-219 -->
<!-- source: src/kimera/container/core/journal.py:101-108 -->

With `--environment-profile`, recovery instead follows the experimental guarded contract: typed intent, same-run ownership, semantic baseline comparison, measurement checks and lock deletion only after verification. That contract is absent from the published PyPI package. The [environment guard](/kimera/explanation/environment-guard/) page defines the invariant, and [Operations](/kimera/how-to/operations/) gives the recovery procedure.

## The service account is part of the test

The Helm chart grants its service account a deliberate scope, and Kimera reports what that access can reach. A finding is a statement about this access level, not about every identity in the cluster.
<!-- source: deploy/helm/kimera/values.yaml:18-26 -->

- `kimera-reader` (ClusterRole) grants cluster-wide `get` and `list` on namespaces, pods, services, endpoints, service accounts, Secrets, ConfigMaps, workloads, NetworkPolicies and RBAC objects. It also grants `create` on `selfsubjectaccessreviews`.
  <!-- source: deploy/helm/kimera/templates/rbac.yaml:4-26 -->
- `kimera-pentest` (Role in `targetNamespace`) grants `create` on pods and deployments, `create`, `delete` and `get` on pods and `pods/exec`, and `create` and `delete` on NetworkPolicies.
  <!-- source: deploy/helm/kimera/templates/rbac.yaml:45-65 -->

The ClusterRole lets the service account read every Secret in the cluster. The chart describes the namespace write access as "dry-run safe". RBAC authorizes a dry-run request exactly like a real one, so the service account can create real pods and deployments.
<!-- source: deploy/helm/kimera/values.yaml:25-26 -->
<!-- source: Kubernetes API concepts, "Dry-run authorization", https://kubernetes.io/docs/reference/using-api/api-concepts/#dry-run-authorization -->

The MCP server configures no authentication. Over stdio the client is the process that started the server. Over `--http`, any client that reaches the endpoint can call every tool.
<!-- source: src/kimera/mcp/server.py:47-67 (MCPServer constructed without auth), 384-392 -->

## Known defect: technique parameters are not validated

Technique parameters are substituted into probe fields by plain string replacement, with no quoting or escaping. The values come from the MCP `params` argument, the CLI `--param` option, and the target namespace name.
<!-- source: src/kimera/core/technique_engine.py:143-160 -->
<!-- source: src/kimera/mcp/server.py:174,252; src/kimera/cli/technique.py:66-72,92 -->
<!-- source: src/kimera/core/technique_engine.py:150 (namespace added to params) -->

The resolved script runs as shell inside the target pod. A value containing shell metacharacters therefore executes as shell there.
<!-- source: src/kimera/core/technique_engine.py:110-122 -->

The `parameters:` block in a technique YAML is loaded but never read. No type, pattern or allow-list check applies to any value.
<!-- source: src/kimera/core/technique_registry.py:47 (only reference to .parameters in src/kimera) -->

An agent that reads cluster state or untrusted text can be steered into passing such a value. Executing attacker-controlled input from cluster state or LLM output is in scope under [`SECURITY.md`](https://github.com/dynatrace-oss/kimera/blob/main/SECURITY.md). A dry run returns the resolved script in `raw_output`, which is the only check available before execution.
<!-- source: SECURITY.md:24-27; src/kimera/core/technique_engine.py:116-119 -->
