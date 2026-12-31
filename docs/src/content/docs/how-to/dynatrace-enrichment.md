---
title: Dynatrace enrichment
description: "Configure Dynatrace credentials, enrich remediation prompts and run provider-native DQL queries."
audience: "Operators using Dynatrace evidence with generated remediation or direct investigation queries"
prerequisites:
  - "Kimera installed with the required model extras"
  - "DT_ENVIRONMENT and DT_PLATFORM_TOKEN for an authorized Dynatrace environment"
  - "Authorization for any cluster mutation caused by generated remediation"
risk: "Medium for external provider queries; high when generated remediation is applied"
expected_result: "Provider context reaches the remediation prompt or DQL records return as evidence"
cleanup: "No cluster cleanup applies to queries; revert applied remediation through Operations and revoke or rotate credentials when no longer needed"
---

Kimera can pull context from an observability platform into its LLM remediation prompts, and can run the platform's own queries directly. Dynatrace is the built-in provider.

:::caution
`kimera generate --apply` writes the generated resources to the cluster. Run it only against a cluster you own or are authorized to test. See [authorized use](/kimera/explanation/authorized-use/).
:::

## Credentials and dependencies

The Dynatrace provider reads two environment variables: `DT_ENVIRONMENT` and `DT_PLATFORM_TOKEN`. Without both, enrichment is skipped. Direct queries and enrichment use the `mcp-server` extra. LLM remediation and the `llm-query` strategy also use the `llm` extra; the published `all` extra includes both.

## Enrich remediation

`--enrich dynatrace` adds KSPM and Smartscape data to the remediation prompt:

```bash illustrative
kimera -n target-namespace generate --type missing-network-policies --enrich dynatrace
kimera -n target-namespace generate --type missing-network-policies --enrich dynatrace --enrich-strategy llm-query
```

`--enrich-strategy` selects how the data is fetched: `targeted` (default) pulls a fixed set keyed to the exploit type, `llm-query` lets the model compose the query, and `davis` uses the Davis analytics endpoint. These commands write only the local manifest. Application and rollback belong to [Remediation](/kimera/how-to/remediation/).

## Query directly

`kimera query` runs a query in the provider's own language — DQL for Dynatrace — and returns the records, which is how to measure whether a control had the effect it claims:

```bash illustrative
kimera query 'fetch spans, from: -1h | filter k8s.namespace.name == "unguard" | limit 10'
kimera query '<query>' --provider dynatrace --json > evidence.json
```

A provider that refuses the request (HTTP 403) is reported as a denial naming the gateway, and the command exits non-zero. A scope problem is a fact about the token, not an empty result.

## Adding a provider

Enrichment and querying are two protocols, `EnrichmentProvider` and `QueryProvider`, defined in `src/kimera/core/enrichment.py`. A new provider implements either or both under `src/kimera/container/integrations/<provider>/`. The query language stays the provider's own, so no cross-platform translation layer is involved.
