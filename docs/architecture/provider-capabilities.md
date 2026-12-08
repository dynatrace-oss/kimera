# Provider capabilities

`ProviderRegistry` reports which requested capabilities a provider declares in one environment.
It matches `source` and `environment` exactly, including case and surrounding spaces.
Blank identifiers and duplicate registrations are invalid. A change to a declaration needs a new registry.

This example uses a fictional provider. Logs are required and traces are optional.

```pycon
>>> from kimera.domain.provider_capabilities import (
...     CapabilityRequest,
...     EvidenceKind,
...     ProviderDescriptor,
...     ProviderHealth,
...     ProviderRegistry,
... )
>>> provider = ProviderDescriptor.model_validate(
...     {
...         "source": "example-archive",
...         "environment": "tenant-east",
...         "version": "2",
...         "health": "healthy",
...         "capabilities": ["logs", "query"],
...         "limits": {"max_rows": 100},
...     }
... )
>>> registry = ProviderRegistry([provider])
>>> request = CapabilityRequest.model_validate(
...     {
...         "source": "example-archive",
...         "environment": "tenant-east",
...         "required": ["logs"],
...         "optional": ["traces"],
...     }
... )
>>> result = registry.negotiate(request)
>>> result.coverage.value, result.available == {EvidenceKind.LOGS}
('degraded', True)
>>> result.missing_required, result.missing_optional == {EvidenceKind.TRACES}
(frozenset(), True)
>>> result.provider.health is ProviderHealth.HEALTHY
True
>>> result.provider.limits.max_rows
100

```

`EvidenceKind` names six evidence types: `vulnerability_findings`, `runtime_events`, `logs`,
`traces`, `problems` and `entity_topology`. The `query` and `write_back` capabilities are independent
of each evidence type. A zero-row response says nothing about access. Negotiation makes no requests
and grants no permissions.

Required and optional sets must be disjoint and name at least one capability between them.
A missing registration (`result.provider is None`) or unavailable provider supplies nothing.
A missing required capability makes coverage `unavailable`, even when other requested capabilities are available.
Otherwise, degraded health or a missing optional capability makes coverage `degraded`. Full coverage from a healthy provider is `available`.

`ProviderLimits` holds nonnegative whole numbers for `max_rows`, `max_bytes`, `max_elapsed_ms`
and `max_lookback_seconds`. A missing or null limit is unknown. A declared zero is a limit of zero.
Limits describe the provider and do not change coverage.
