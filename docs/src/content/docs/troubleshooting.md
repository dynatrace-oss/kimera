---
title: Troubleshooting
description: This page covers common problems.
---

The failure modes below are the ones Kimera reports in its output. Each lists what causes it and what to change.

:::caution
Some fixes below involve commands such as `kimera validate-control` that act on a cluster. Run them only against a cluster you own or are authorized to test. See [authorized use](/kimera/authorized-use/).
:::

## `UNKNOWN (no probe tool)`

A connectivity or DNS probe prints this when the probe pod's image carries none of the tools it needs — `nc`, `bash` with `timeout`, `curl`, `wget`, `nslookup`, or `getent`. It means the path could not be tested, not that it was blocked. Kimera keeps this distinct from a closed or blocked result so it is never read as a working control. Use a probe pod image that includes a shell network tool, or read the result as untested.

## `ERROR` verdicts from `kimera validate-control`

A validation check reports `error` when it could neither pass nor fail — typically an admission submission that the API server rejected for a reason other than the policy under test, shown as `ERROR (HTTP <status>)` or `ERROR: <ExceptionType>`. Check the service account's permissions in the target namespace and the admission webhook's own health, then rerun. The command exits 0 whatever the verdicts, so read the result from `--json` rather than the exit code; the [defense validation](/kimera/concepts/defense-validation/) page covers the verdicts.

## 401 or 403 from the Kubernetes API

A read that the API forbids raises a permission error (HTTP 401 or 403). The bundled RBAC grants cluster-wide read and namespace-scoped write; a token with less access reports the denial rather than an empty result. Grant the missing verb, or point Kimera at a namespace the token can read.

## A provider refuses a query

`kimera query` reports a denial and exits non-zero when the observability provider returns HTTP 403. The message names the gateway that refused it. This is a fact about the token's scope, not an empty result — widen the token's scope or query a resource it may read.

## No LLM backend available

Generation commands fail with "No LLM backend available" when none of the backends is reachable. Set `ANTHROPIC_API_KEY` for the Anthropic API, install and sign in to the `claude` CLI for a subscription, or pass a prefixed model such as `openai/gpt-4o` with the litellm extra. `KIMERA_LLM_PROVIDER` forces a specific backend and fails loudly when its requirement is unmet, rather than answering from a different model.

## A missing optional extra

A feature behind an extra reports which extra to install. Remediation generation through the Anthropic SDK needs `uv sync --extra llm`; a `provider/model` identifier needs `uv sync --extra litellm`; the `kimera-mcp` server needs the `mcp-server` extra. Install the named extra and rerun.

## The in-cluster MCP server is unreachable

The Helm server Deployment runs `kimera-mcp --http` without a listen host, and the installed `mcp` library binds streamable HTTP to `127.0.0.1` by default, so the ClusterIP Service may not reach the server. This has not been verified on a live cluster. Until it is, prefer the Helm Job mode for in-cluster scans; see [Helm values](/kimera/reference/helm/).

## Every technique is blocked by the noise budget

When `attempt_technique` returns `blocked_by: noise_budget` for every technique, the budget value is likely one the filter does not recognise, which allows nothing. Use `aggressive`, `cautious`, or `stealth`; see the [noise budget](/kimera/concepts/noise-budget/) page.
