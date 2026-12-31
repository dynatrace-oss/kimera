---
title: Troubleshooting
description: "Map common Kimera failure output to causes, permission fixes, provider scope and safe next steps."
audience: "Users and operators diagnosing Kimera command or MCP failures"
prerequisites:
  - "The failing command output or MCP response"
  - "Access rules for the affected cluster or provider"
risk: "Varies by fix; cluster-facing checks and mutations carry the risk stated on their own pages"
expected_result: "The reader can distinguish an untested check, permission denial, missing backend, configuration defect or noise-budget refusal"
cleanup: "No cleanup applies to diagnosis; follow the cleanup instructions for any command used while testing a fix"
---

The failure modes below are the ones Kimera reports in its output. Each lists what causes it and what to change.

:::caution
Some fixes below involve commands such as `kimera validate-control` that act on a cluster. Run them only against a cluster you own or are authorized to test. See [authorized use](/kimera/explanation/authorized-use/).
:::

## `UNKNOWN (no probe tool)`

A probe prints this when the probe pod's image lacks the tool class that probe uses: `nc` or `bash` with `timeout` for TCP, `nslookup` or `getent` for DNS, and `curl` or `wget` for HTTP. It means the path could not be tested, not that it was blocked. Kimera keeps this distinct from a closed or blocked result so it is never read as a working control. Use a probe pod image that includes a shell network tool, or read the result as untested.

## `ERROR` verdicts from `kimera validate-control`

A validation check reports `error` when it could neither pass nor fail. In admission validation this covers an API response other than 403 or 422, shown as `ERROR (HTTP <status>)`, or another exception, shown as `ERROR: <ExceptionType>`. A 403 or 422 always counts as the expected rejection even when the cause is caller RBAC rather than the policy under test, so inspect the evidence instead of treating every PASS as policy proof. Check the service account's permissions in the target namespace and the admission webhook's own health, then rerun. The command exits 0 whatever the verdicts, so read the result from `--json` rather than the exit code; the [defense validation](/kimera/explanation/defense-validation/) page covers the verdicts.

## 401 or 403 from the Kubernetes API

A read that the API forbids raises a permission error (HTTP 401 or 403). The bundled RBAC grants cluster-wide read and namespace-scoped write; a token with less access reports the denial rather than an empty result. Grant the missing verb, or point Kimera at a namespace the token can read.

## A provider refuses a query

`kimera query` reports a denial and exits non-zero when the observability provider returns HTTP 403. The message names the gateway that refused it. This is a fact about the token's scope, not an empty result — widen the token's scope or query a resource it may read.

## No LLM backend available

Generation commands fail with "No LLM backend available" when none of the backends is reachable. Set `ANTHROPIC_API_KEY` for the Anthropic API, install and sign in to the `claude` CLI for a subscription, or pass a prefixed model such as `openai/gpt-4o` with the litellm extra. `KIMERA_LLM_PROVIDER` forces a specific backend and fails loudly when its requirement is unmet, rather than answering from a different model.

## A missing optional extra

A feature behind an extra reports which extra to install. Remediation generation through the Anthropic SDK needs `uv sync --extra llm`; a `provider/model` identifier needs `uv sync --extra litellm`; the `kimera-mcp` server needs the `mcp-server` extra. Install the named extra and rerun.

## The in-cluster MCP server is unreachable

The Helm server Deployment runs `kimera-mcp --http` without a listen host, and the resolved `mcp` 2.2.0 library binds streamable HTTP to `127.0.0.1` by default. Neither the chart nor the CLI supplies an override, so the ClusterIP Service is not a working in-cluster access path by default. Prefer the Helm Job mode for in-cluster scans; see [Helm values](/kimera/reference/helm/).

## Every technique is blocked by the noise budget

When `attempt_technique` returns `blocked_by: noise_budget` for every technique, the budget value is likely one the filter does not recognise, which allows nothing. Use `aggressive`, `cautious`, or `stealth`; see the [noise budget](/kimera/explanation/noise-budget/) page.
