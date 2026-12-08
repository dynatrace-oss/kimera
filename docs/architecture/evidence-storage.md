# Evidence storage

Decision, 2026-12-08: Python writers on multiple hosts share a deployment-managed PostgreSQL database outside the observed cluster. Raw evidence goes to a versioned S3-compatible bucket. Neither service is installed by Kimera. The Kubernetes operator does not need database or bucket credentials for deterministic validation.

## What identifies an observation

`kimera.domain.evidence_graph.EvidenceGraph` defines the interchange format. An observation key identifies one record. Its provider reference identifies the native entity by source, environment, kind and unmodified ID. A repeat observation gets a new key even when its native reference is unchanged.

A workload link records the cluster identity, workload UID and rollout revision on both endpoint observations. The same UID can span several rollouts. Pod names, image tags and observation times do not establish revision identity. A reader retains unresolved observations without a link. The observation instant must fall within the endpoint windows. A window includes its start and excludes its end. These are assertions about the observed system, not ingestion times.

## Relational records

`src/kimera/domain/migrations/001_evidence_graph.sql` creates the `evidence_graph` schema in one transaction. It stores nodes, edges and run-owned object references. Constraints check both endpoints on insertion. Records are append-only. A duplicate observation key fails instead of replacing its evidence.

The database owner applies the migration once in a UTF-8 database, before enabling writers. An ingest identity needs schema usage and table `SELECT` and `INSERT`. A reader needs schema usage and `SELECT`. Neither needs schema ownership. Each deployment supplies its database endpoint and credentials at runtime and uses authenticated TLS. To roll back a consumer, stop its writes and retain the schema. Reapplying the migration to an existing schema fails without modifying its records.

SQLite would put the shared database behind a single writer host. The five-provider correlation needs joins by observation key and time, not a graph database.

## Raw evidence

The Python writer uses short-lived credentials scoped to its bucket prefix. It obtains the effective lifecycle settings and object version from the store. A separately authorized reader fetches that exact version and verifies its SHA-256 hash. The manifest contains the run reference, object coordinates and hash, schema version, native provider references, redaction status and expiry. It contains neither object bytes nor credential fields.

Each deployment must set a positive retention period before writing. There is no default. Versioning must be enabled. Both current-version expiration and noncurrent-version expiration must match the configured period for the evidence prefix. The logical expiry is the storage time plus that period in elapsed UTC days. Readers must honor it even if the object is still present. Noncurrent-version expiration starts when a version becomes noncurrent, so bucket deletion is not a wall-clock guarantee from the original write.

This contract validates supplied metadata. It does not inspect a live lifecycle policy, fetch an object, verify its bytes, or enforce reader access after expiry.
