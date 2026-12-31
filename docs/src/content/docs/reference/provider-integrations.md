---
title: Provider integrations
description: Provider evidence and enrichment surfaces, their execution state, credentials and deep-dive references.
audience: Operators and contributors evaluating provider-backed evidence or enrichment
prerequisites:
  - Architecture
  - Provider-specific authorization and credentials when using a live provider
risk: Varies by provider; live Dynatrace queries contact external services, while most integration-tree readers are offline libraries
expected_result: The reader can identify the exact provider surface, release state, input boundary and operational procedure
cleanup: No cleanup applies to this reference page; provider procedures name their own credential and data-handling boundary
---

Provider-neutral semantics stay in the main documentation. Provider-native query languages, identifiers and permission behavior stay in the linked deep dives. No provider adapter is interchangeable with another unless its capability declaration says so.

## Status matrix

| Provider or surface | Status | Execution surface | Input and network boundary |
|---|---|---|---|
| Dynatrace enrichment and direct query | Shipped in the published Python package | `kimera generate --enrich dynatrace` and `kimera query` | Uses `DT_ENVIRONMENT` and `DT_PLATFORM_TOKEN`; calls the configured Dynatrace environment |
| Dynatrace evidence provider and entity resolver | Experimental in this integration tree | Python library only | Bounded evidence reads; no CLI or MCP execution surface |
| Trivy report importer | Experimental in this integration tree | Python library only | Offline import of caller-supplied JSON bytes |
| CISA KEV enrichment | Experimental in this integration tree | Python library in the `kev` extra | Offline matching against caller-supplied catalog bytes |
| EPSS enrichment | Experimental in this integration tree | Python library in the `kev` extra | Offline matching against caller-supplied FIRST daily data |
| Tetragon export reader | Experimental in this integration tree | Python library only | Offline read of local JSON-lines export files |
| Kubescape relevancy reader | Experimental in this integration tree | Python library only | Reads one named object through a caller-supplied Kubernetes client |
| Falco alert reader | Experimental in this integration tree | Python library only | Offline read of caller-supplied local JSON-lines files |
| Provider capability registry | Experimental in this integration tree | Python domain library only | Exact in-memory declarations; no discovery or network lookup |
| PostgreSQL evidence graph schema | Experimental in this integration tree | SQL schema and tests | Database migration artifact, not a running service |

## Dynatrace operational entry

[Dynatrace enrichment](/kimera/how-to/dynatrace-enrichment/) is the only provider workflow with a published CLI path. It covers `targeted`, `llm-query` and `davis` strategies, token variables, direct DQL queries and permission-denied behavior.

The integration tree adds two separate Dynatrace library surfaces:

- [Entity resolution](https://github.com/dynatrace-oss/kimera/blob/main/docs/architecture/dynatrace-entity-resolution.md): maps workload identity to entity candidates without querying a tenant.
- [Bounded evidence](https://github.com/dynatrace-oss/kimera/blob/main/docs/architecture/dynatrace-evidence.md): reads vulnerability findings, Kubernetes events, problems, logs and spans under explicit query and identity limits.

Neither surface is in the published PyPI 0.4.6 wheel.

## Offline evidence readers

These adapters preserve provenance and coverage gaps instead of turning missing evidence into a negative finding:

- [Trivy importer](https://github.com/dynatrace-oss/kimera/blob/main/docs/architecture/trivy-importer.md) imports image and Kubernetes findings with database provenance and digest-based container matches.
- [KEV enrichment](https://github.com/dynatrace-oss/kimera/blob/main/docs/architecture/kev.md) checks findings against caller-supplied CISA catalog bytes.
- [EPSS enrichment](https://github.com/dynatrace-oss/kimera/blob/main/docs/architecture/epss.md) joins dated EPSS scores and compares values only within a model version.
- [Tetragon exports](https://github.com/dynatrace-oss/kimera/blob/main/docs/architecture/tetragon.md) reads local event exports with explicit coverage gaps.
- [Kubescape relevancy](https://github.com/dynatrace-oss/kimera/blob/main/docs/architecture/kubescape.md) distinguishes filtered workload matches from image findings.
- [Falco alerts](https://github.com/dynatrace-oss/kimera/blob/main/docs/architecture/falco.md) reads retained alert segments by Pod UID and event time.

[Finding evidence](https://github.com/dynatrace-oss/kimera/blob/main/docs/architecture/finding-evidence.md) describes how independently collected evidence is compared. Even a digest match, KEV listing and EPSS score together do not prove reachability or an incident.

## Evidence storage and projection

The experimental evidence architecture separates local evidence analysis from Kubernetes API projection:

- [Evidence storage](https://github.com/dynatrace-oss/kimera/blob/main/docs/architecture/evidence-storage.md) defines relational evidence storage.
- [Evidence API](https://github.com/dynatrace-oss/kimera/blob/main/docs/architecture/evidence-api.md) defines passive `ProviderBinding` and `EvidenceBundle` projections.
- [Evidence MCP reader](https://github.com/dynatrace-oss/kimera/blob/main/docs/architecture/evidence-reader.md) serves a redacted view of one saved assessment selected by the operator.

These surfaces do not fetch external evidence, verify external manifest signatures or reconcile provider state.
