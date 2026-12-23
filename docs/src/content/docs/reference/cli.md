---
title: CLI
description: This reference lists the CLI commands.
---

The `kimera` command groups every assessment, exploitation and remediation command. Options defined on the group apply to all of them and go before the command name.

Global options:

- `-n`, `--namespace` — target namespace. Default `default`. A profile named after the namespace loads automatically when it exists.
- `-p`, `--profile` — config profile name. Overrides the namespace-matched profile.
- `--environment-profile` — strict environment authorization profile for guarded mutation execution. Also read from `KIMERA_ENVIRONMENT_PROFILE`.
- `--approval` — signed approval artifact required when that environment profile opts in. Also read from `KIMERA_APPROVAL`.
- `--dry-run` — preview changes without applying them.
- `--debug` — enable debug output.
- `-v`, `--verbose` — enable verbose output.
- `--non-interactive` — never prompt; assume the safe answer at every confirmation.
- `--yes` — affirm destructive confirmations. Takes effect only with `--non-interactive`.

:::caution
Several commands below change cluster state: they apply vulnerabilities, apply generated resources, create probe pods, or roll deployments back. Run them only against a cluster you own or are authorized to test. See [authorized use](/kimera/authorized-use/).
:::

## `kimera assess`

Scans every deployment in the namespace against the CIS Kubernetes Benchmark checks and prints the findings.

- `--json` — emit the report as JSON instead of a table.

An optional `SERVICE` argument is accepted but the scan always covers every deployment in the namespace.

## `kimera exploit`

Demonstrates one exploit against a mapped workload. Run with no argument to list the available exploit types.

- `EXPLOIT_TYPE` — exploit to run, for example `privileged-containers`.
- `--mode` — one of `info`, `vulnerable`, or `demo`. Default `demo`.
- `--service` — workload to exploit. Defaults to the profile's `exploit_mappings` entry for the type.
- `--json` — write a findings document to stdout; all other output goes to stderr.

Under the global `--dry-run`, `vulnerable` mode previews the make-vulnerable path and `demo` mode does not inject the vulnerability before demonstrating. See [safety model](/kimera/concepts/safety-model/).

## `kimera exploit-all`

Runs every exploit mapped in the active profile in turn, pausing for confirmation between them.

## `kimera vuln`

Applies every standard vulnerability to the profile's mapped workloads. Prompts for confirmation unless `--dry-run` is set; combine `--non-interactive` with `--yes` to proceed without a prompt.

## `kimera vuln-service`

Applies a named vulnerability to one workload.

- `SERVICE` — target workload.
- `VULN_TYPE` — one of `privileged`, `capabilities`, `host-namespace`, `no-limits`, `no-network-policies`, `rbac`, or `all`.

## `kimera secure`

Prints remediation guidance for an exploit type, or for every mapped type when no argument is given.

- `EXPLOIT_TYPE` — exploit type to remediate.
- `-s`, `--service` — override the target workload.

## `kimera secure-service`

Prints the remediation commands for one named workload.

- `SERVICE` — target workload.

## `kimera verify`

Checks each targeted workload for privileged mode, dangerous capabilities, host-namespace access, missing resource limits, and the presence of NetworkPolicies, then prints a pass or fail per workload.

## `kimera rollback`

Rolls a deployment back to a previous revision.

- `SERVICE` — workload to roll back. Omit to roll back every resolved workload.
- `-r`, `--revision` — revision number to roll back to.

## `kimera rollback-original`

Rolls every targeted workload back to revision 1.

## `kimera revert`

Reverses the operations recorded in the journal (`.kimera-state.json`) for the `-n` namespace, then deletes the whole journal file, including any entries for other namespaces. MCP and `kimera technique run` actions are never journaled, so revert cannot undo them. See [revert](/kimera/getting-started/revert/) and the [safety model](/kimera/concepts/safety-model/).

- `EXPLOIT_TYPE` — revert only this exploit type instead of the whole journal.

## `kimera complete-manual-recovery`

Closes a guarded run that the operator repaired by hand, after the runbook's manual-recovery steps. Requires `--environment-profile` or `KIMERA_ENVIRONMENT_PROFILE`; the command verifies the repaired state against the run baseline before it closes the run and releases the environment lock. It exits non-zero while the run remains open. See [authorized environment profiles](/kimera/reference/configuration/#authorized-environment-profiles).

- `--acknowledge-missing-object-accounting` — confirm that automatic object accounting is unavailable for the repaired run. Without it the command refuses to close the run.

## `kimera status`

Prints the namespace state, each deployment's ready replicas, and a quick security check of the targeted workloads.

## `kimera apply`

Applies Kubernetes resources from a YAML file and records the operation in the journal.

- `FILE` — path to the YAML manifest to apply.

## `kimera validate-control`

Tests whether security controls block attacks. Admission tests submit resources with server-side dry-run, network-policy tests create a short-lived probe pod, and RBAC analysis reads bindings and role rules. Under the global `--dry-run`, network-policy and admission probes are skipped while RBAC analysis still runs. The command exits 0 whatever the verdicts, so a pipeline reads the result from `--json` rather than the exit code. See [defense validation](/kimera/concepts/defense-validation/).

- `--type` — one of `network-policy`, `admission`, `rbac`, or `all`. Default `all`.
- `--json` — emit results as JSON.

## `kimera enforce`

Manages Cilium-based NetworkPolicy enforcement. The command is a group with three subcommands.

### `enforce enable`

Checks for Cilium enforcement and prints install guidance when it is not found.

### `enforce disable`

Prints guidance for removing Cilium and disabling enforcement.

### `enforce status`

Prints whether NetworkPolicy enforcement is installed and, when active, the Cilium image and replica counts.

## `kimera generate`

Generates remediation or exploit YAML with an LLM, then optionally applies it.

- `--mode` — `remediate` or `exploit`. Default `remediate`.
- `--type` — one of `all`, `privileged-containers`, `dangerous-capabilities`, `host-namespace-sharing`, `missing-resource-limits`, `missing-network-policies`, or `rbac-abuse`. Default `missing-network-policies`.
- `--service` — target workload for exploit mode.
- `-o`, `--output` — output file path. Defaults to `kimera-remediations.yaml`, or `kimera-exploit.yaml` in exploit mode.
- `--model` — model identifier. Default `claude-sonnet-4-6`. A `provider/model` prefix routes through litellm.
- `--apply` — apply the generated resources after writing them.
- `--enrich` — enrich the LLM context from an observability provider; `dynatrace` is the built-in choice.
- `--enrich-strategy` — one of `targeted`, `llm-query`, or `davis`. Default `targeted`.
- `--from-findings` — a findings document from `kimera exploit --json`, used to scope remediation to the exploited workload.
- `--scope` — `targeted` or `namespace`. Defaults to `targeted` with findings, `namespace` without.
- `-y`, `--yes` — skip the apply confirmation prompt.

## `kimera query`

Runs a query against an observability provider in the provider's own query language and prints the records.

- `QUERY_STRING` — the query to run.
- `--provider` — provider to query. Default `dynatrace`.
- `--json` — emit records as JSON.

## `kimera technique`

Lists and runs ATT&CK-mapped techniques from the registry. The command is a group with two subcommands.

### `technique list`

Shows the techniques in the registry.

- `--phase` — show only techniques in this phase.

### `technique run`

Runs one technique against a target and reports its evidence.

- `TECHNIQUE_ID` — technique to run.
- `--pod` — target pod for `exec`-mode techniques.
- `--param KEY=VALUE` — value for a `{{ KEY }}` placeholder in the technique's probes. Repeatable.
- `--dry-run` — print the resolved probe script without running it. The global `--dry-run` selects the same preview.
- `--json` — emit the result as JSON.

Parameter values are substituted into probe fields by plain text replacement, neither validated nor shell-quoted. See [safety model](/kimera/concepts/safety-model/).
