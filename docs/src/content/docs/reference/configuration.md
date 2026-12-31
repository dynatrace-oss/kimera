---
title: Configuration
description: "Configuration sources, profiles, environment mappings, network topology and the experimental environment-profile schema."
audience: "Operators and contributors configuring Kimera or reviewing guarded execution configuration"
prerequisites:
  - "Basic YAML knowledge"
  - "Safety model"
risk: "None; this reference performs no operation"
expected_result: "The reader can choose the correct configuration layer and identify which fields hold no secrets"
cleanup: "No cleanup applies"
---

Kimera merges configuration from four sources. Later sources override earlier ones:

1. `src/kimera/config/default.yaml` — the packaged defaults.
2. A profile file, when one is selected.
3. Environment variables.
4. Runtime flags passed on the command line.

The merged result is validated against the `ToolkitConfig` schema before any command runs.

## Profiles

A profile is a YAML file under the config directory's `profiles/` folder. It can set the namespace, the target `services`, the `exploit_mappings` that bind an exploit type to a workload, and the `network_topology` used for NetworkPolicy generation.

`-n <namespace>` loads `profiles/<namespace>.yaml` automatically when that file exists, so one namespace keeps one set of target settings. `-p <name>` selects a profile explicitly and overrides the namespace match. The bundled `unguard` profile is the worked example.

## Authorized environment profiles

An authorized environment profile is separate from the application config profiles above. It belongs to the experimental environment guard in this integration tree and is absent from the published PyPI package. In that contract, it is strict operator-local YAML that authorizes guarded Kubernetes mutation in one exact cluster and namespace. It is never loaded from the packaged config directory, never discovered at a default path, and never selected through an MCP tool argument.

Under that contract, the CLI accepts the path through the global `--environment-profile` option or `KIMERA_ENVIRONMENT_PROFILE`. The MCP server accepts it only from the `KIMERA_ENVIRONMENT_PROFILE` variable in the server process environment. When no path is supplied, legacy unguarded behavior remains unchanged. A profile with an `approval` section also requires a signed artifact for opening a run. The CLI accepts that artifact through `--approval` or `KIMERA_APPROVAL`; the MCP server accepts it only from `KIMERA_APPROVAL` in the server process environment.

The schema is `schema_version: 1`. It pins:

- exact cluster and namespace UIDs;
- exactly one credential mode, either an explicit kubeconfig path and context or in-cluster credentials;
- exact caller username or identity-extra predicates, with optional required groups;
- permitted mutation families and a cumulative object-side-effect budget;
- run and convergence deadlines;
- the HTTPS Dynatrace tenant origin, token environment-variable name, and entity freshness bound;
- an optional non-empty list of trusted raw Ed25519 approval public keys;
- an absolute owner-only state directory;
- the fixed application and reachability measurement matrix.

The profile contains no credential, token, or private-key value. The Dynatrace token is read only from the environment variable named by the profile. Unknown fields, duplicate keys, wildcard caller predicates, ambiguous credential selection, malformed approval keys, relative state paths, and invalid measurement matrices are rejected before API access. The tracked synthetic schema example is `examples/environment-profile.yaml`. Concrete operator profiles remain untracked local data.

Approval is necessary only when the profile opts in and never sufficient by itself. Its expiry affects opening only: joins, recovery, cleanup, and manual-recovery completion do not require the artifact. The [environment guard runbook](https://github.com/dynatrace-oss/kimera/blob/main/docs/security/environment-guard-runbook.md) covers issuance, custody, rotation, revocation, failure classes, and the replay residual.

## Config directory

Configuration ships inside the installed package. `KIMERA_CONFIG_DIR` supplies operator-owned profiles and checks without editing an installed package when set to a directory laid out the same way. It replaces the packaged directory wholesale, so it needs its own `default.yaml`.

## Environment variables

The mappings in `src/kimera/config/env_mappings.yaml` route these variables into the config:

| Variable | Overrides |
| --- | --- |
| `KIMERA_NAMESPACE` | `kubernetes.namespace` |
| `KIMERA_CONTEXT` | `kubernetes.context` |
| `KIMERA_KUBECONFIG` | `kubernetes.kubeconfig_path` |
| `KIMERA_DRY_RUN` | `dry_run` |
| `KIMERA_DEBUG` | `debug` |
| `KIMERA_VERBOSE` | `verbose` |
| `KIMERA_TIMEOUT_ROLLOUT` | `timeouts.rollout` |
| `KIMERA_TIMEOUT_STREAM` | `timeouts.stream` |
| `KIMERA_TIMEOUT_COMMAND` | `timeouts.command` |
| `KIMERA_LOG_LEVEL` | `logging.level` |
| `KIMERA_LOG_FILE` | `logging.file` |

Other variables are read outside this mapping table: `KIMERA_CONFIG_DIR` selects the config directory, `KIMERA_LLM_PROVIDER` forces a completion backend, `KIMERA_ENVIRONMENT_PROFILE` selects the guarded environment profile, and `KIMERA_APPROVAL` selects the signed approval artifact when that profile requires one. The Helm server Deployment sets `KIMERA_TARGET_NAMESPACE`, but that name is in no mapping and is read nowhere in the source, so it has no effect; see [Helm values](/kimera/reference/helm/).

## Timeouts

The `timeouts` block sets three limits in seconds: `rollout` (deployment rollout wait, default 120), `stream` (stream read, default 1), and `command` (in-pod command, default 60). Override them in a profile or through the `KIMERA_TIMEOUT_*` variables.

## LLM provider selection

Commands that call a model, such as remediation generation, pick a backend in this order:

1. `KIMERA_LLM_PROVIDER`, when set, forces a backend: `anthropic`, `litellm`, or `claude-cli`. An unknown value, or one whose requirement is unmet, is an error rather than a silent fallback.
2. A model identifier containing a slash (`provider/model`) routes through litellm.
3. `ANTHROPIC_API_KEY`, when set, selects the Anthropic SDK.
4. The signed-in `claude` CLI, when present on `PATH`.

With none of these available, the command reports that no backend is configured. The default model is `claude-sonnet-4-6`; litellm needs the `litellm` extra, and the Anthropic SDK needs the `llm` extra.
