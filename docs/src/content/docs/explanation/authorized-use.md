---
title: Authorized use
description: "Rules of engagement for Kimera, the entry points that change a cluster and the private vulnerability-reporting path."
audience: "Operators, security reviewers and agent users deciding whether a target is in scope"
prerequisites:
  - "Basic familiarity with Kubernetes namespaces and credentials"
risk: "None; this is a policy and capability-boundary page"
expected_result: "The reader can decide whether a target is authorized and which Kimera entry points mutate it"
cleanup: "No cleanup applies"
---

:::caution
Kimera executes real Kubernetes attack techniques against live clusters: service-account token theft, privilege escalation, lateral movement and defense evasion. It exists for authorized security testing, defensive validation and academic research only.
:::

## Authorized targets

- Kimera runs only on clusters the operator owns or has explicit, written permission to test.
- Kimera is never pointed at production, public or third-party infrastructure without that authorization.

## Liability

Users assume all responsibility and liability for the execution, deployment and use of Kimera.

## Entry points that change a cluster

The MCP server and the `kimera` CLI have opposite technique-execution defaults. The MCP `attempt_technique` tool previews by default. CLI commands with a live mutation path act on the cluster unless `--dry-run` is given.
<!-- source: src/kimera/mcp/server.py:176 -->
<!-- source: src/kimera/cli/__init__.py:81 -->
<!-- source: src/kimera/config/default.yaml:32 -->

| MCP tool | Effect on the cluster |
|---|---|
| `attempt_technique` | Preview by default. With `dry_run=False` it runs the technique. |
| `validate_defense` | Creates one probe pod for `network-policy` and `all`, normally deleting it before return. The unguarded fixed-name path deletes and replaces a pre-existing `kimera-netpol-probe` pod. |
| `assess_target`, `enumerate_attack_surface` | Read only. |
| `list_techniques`, `get_remediation`, `reload_techniques` | No cluster calls. |
<!-- source: src/kimera/mcp/server.py:170-176 (attempt_technique signature) -->
<!-- source: src/kimera/container/validation/network_policy.py:97,182-184 (probe pod created, deleted in finally) -->
<!-- source: src/kimera/core/assessor.py:240; src/kimera/core/enumerator.py:55,128 (list calls only) -->
<!-- source: src/kimera/mcp/server.py:98-108,330-351,364-366 (registry and check lookups, no K8sClient) -->

`enumerate_attack_surface` lists Secrets in the target namespace. The API returns their values to the Kimera process, and the tool keeps only names and types.
<!-- source: src/kimera/core/enumerator.py:126-131 -->

Under the global `--dry-run`, the CLI suppresses object-mutating paths. It does not make every command inert: assessment and enumeration still read the cluster, and an exploit demonstration still executes its probe scripts in the target pod against the current configuration:

- Exploit vulnerability-injection paths and rollback preview the write without issuing it.
  <!-- source: src/kimera/cli/exploit.py:88-107; src/kimera/cli/rollback.py:68-73 -->
- `kimera technique run` treats the global flag like its own `--dry-run` flag.
  <!-- source: src/kimera/cli/technique.py:100-117 -->
- `kimera validate-control` still runs only when `--type rbac` is selected; every other `--type`, including `all`, returns before validation.
  <!-- source: src/kimera/cli/validate.py:56-61 -->

The [safety model](/kimera/explanation/safety-model/) describes what each control guarantees and the known parameter defect. The [CLI reference](/kimera/reference/cli/) lists every command.

## Reporting a vulnerability in Kimera

Security issues in Kimera itself are reported privately through [GitHub Security Advisories](https://github.com/dynatrace-oss/kimera/security/advisories), never in a public issue. A report names the affected version, the environment and the steps to reproduce. The maintainers acknowledge a report within five working days.
<!-- source: SECURITY.md:14-20 -->

A technique doing what it documents is not a vulnerability. In scope are defects that let Kimera affect a cluster or namespace the operator did not target, leak credentials it handles, or execute attacker-controlled input from cluster state or LLM output. The full policy is in [`SECURITY.md`](https://github.com/dynatrace-oss/kimera/blob/main/SECURITY.md).
<!-- source: SECURITY.md:22-27 -->
