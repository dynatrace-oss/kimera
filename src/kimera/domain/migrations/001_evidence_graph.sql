-- Copyright 2026 Dynatrace LLC
--
-- Licensed under the Apache License, Version 2.0 (the "License");
-- you may not use this file except in compliance with the License.
-- You may obtain a copy of the License at
--
--     https://www.apache.org/licenses/LICENSE-2.0
--
-- Unless required by applicable law or agreed to in writing, software
-- distributed under the License is distributed on an "AS IS" BASIS,
-- WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
-- See the License for the specific language governing permissions and
-- limitations under the License.

BEGIN;
CREATE SCHEMA evidence_graph;
SET LOCAL search_path = pg_catalog, evidence_graph, pg_temp;

-- Match Python's Unicode whitespace without folding opaque identifiers or depending on locale.
CREATE FUNCTION evidence_graph.nonblank(text) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    SELECT btrim($1, U&'\0009\000A\000B\000C\000D\001C\001D\001E\001F\0020\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000') <> ''
$$;
CREATE DOMAIN evidence_graph.label AS text COLLATE "C" CHECK (nonblank(VALUE));
CREATE DOMAIN evidence_graph.instant AS timestamptz CHECK (
    VALUE BETWEEN timestamptz '0001-01-01 00:00:00+00' AND timestamptz '9999-12-31 23:59:59.999999+00'
);
CREATE DOMAIN evidence_graph.confidence AS double precision CHECK (VALUE BETWEEN 0 AND 1);
CREATE TYPE evidence_graph.node_kind AS ENUM (
    'cluster', 'namespace', 'workload', 'container', 'image', 'package', 'vulnerability', 'exposure',
    'security_control', 'runtime_event', 'dynatrace_entity', 'validation_run', 'operation', 'finding'
);
CREATE TYPE evidence_graph.edge_kind AS ENUM ('observed_workload', 'contains', 'affects', 'reports');

CREATE TABLE evidence_graph.nodes (
    node_id label PRIMARY KEY,
    kind node_kind NOT NULL,
    source label NOT NULL,
    environment label NOT NULL,
    native_kind label NOT NULL,
    native_id label NOT NULL,
    display_name label,
    cluster label,
    workload_uid label,
    rollout_revision label,
    source_version label NOT NULL,
    observed_at instant NOT NULL,
    valid_from instant NOT NULL,
    valid_until instant,
    confidence confidence NOT NULL,
    validity tstzrange GENERATED ALWAYS AS (tstzrange(valid_from, valid_until, '[)')) STORED,
    UNIQUE (node_id, kind),
    CHECK (valid_until IS NULL OR valid_from < valid_until),
    CHECK ((cluster IS NULL) = (workload_uid IS NULL) AND (rollout_revision IS NULL OR cluster IS NOT NULL))
);

CREATE TABLE evidence_graph.edges (
    edge_id label PRIMARY KEY,
    kind edge_kind NOT NULL,
    source_id label NOT NULL REFERENCES evidence_graph.nodes,
    target_id label NOT NULL REFERENCES evidence_graph.nodes,
    source label NOT NULL,
    source_version label NOT NULL,
    observed_at instant NOT NULL,
    valid_from instant NOT NULL,
    valid_until instant,
    confidence confidence NOT NULL,
    CHECK (valid_until IS NULL OR valid_from < valid_until)
);

CREATE FUNCTION evidence_graph.check_endpoints() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, evidence_graph, pg_temp AS $$
DECLARE
    span tstzrange := tstzrange(NEW.valid_from, NEW.valid_until, '[)');
BEGIN
    IF NOT EXISTS (
        SELECT FROM nodes s, nodes t
        WHERE s.node_id = NEW.source_id AND t.node_id = NEW.target_id
          AND s.validity @> NEW.observed_at::timestamptz AND t.validity @> NEW.observed_at::timestamptz
          AND s.validity @> span AND t.validity @> span
          AND CASE WHEN NEW.kind = 'observed_workload' THEN
                s.node_id <> t.node_id AND t.kind = 'workload' AND s.rollout_revision IS NOT NULL
                AND (s.cluster, s.workload_uid, s.rollout_revision) = (t.cluster, t.workload_uid, t.rollout_revision)
                AND s.validity @> s.observed_at::timestamptz AND t.validity @> s.observed_at::timestamptz
              ELSE s.kind <> 'workload' AND t.kind <> 'workload' END
    ) THEN
        RAISE EXCEPTION 'invalid endpoints for edge %', NEW.edge_id USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER check_endpoints BEFORE INSERT ON evidence_graph.edges
    FOR EACH ROW EXECUTE FUNCTION evidence_graph.check_endpoints();

CREATE FUNCTION evidence_graph.valid_provider_refs(refs jsonb) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE SET search_path = pg_catalog, evidence_graph, pg_temp AS $$
DECLARE
    ref jsonb;
    keys constant text[] := ARRAY['source', 'environment', 'kind', 'native_id'];
BEGIN
    IF jsonb_typeof(refs) <> 'array' OR refs = '[]'::jsonb THEN
        RETURN false;
    END IF;
    FOR ref IN SELECT value FROM jsonb_array_elements(refs) LOOP
        IF jsonb_typeof(ref) <> 'object' OR NOT (ref ?& keys) OR ref - keys <> '{}'::jsonb THEN
            RETURN false;
        END IF;
        IF EXISTS (
            SELECT FROM jsonb_each(ref) WHERE jsonb_typeof(value) <> 'string' OR NOT nonblank(value #>> '{}')
        ) THEN
            RETURN false;
        END IF;
    END LOOP;
    RETURN true;
END;
$$;

CREATE TABLE evidence_graph.bundles (
    run_id label NOT NULL,
    run_kind node_kind GENERATED ALWAYS AS ('validation_run'::node_kind) STORED,
    FOREIGN KEY (run_id, run_kind) REFERENCES evidence_graph.nodes (node_id, kind),
    storage_type text NOT NULL CHECK (storage_type = 's3'),
    bucket label NOT NULL,
    object_key label NOT NULL,
    version_id label NOT NULL CHECK (version_id <> 'null'),
    PRIMARY KEY (bucket, object_key, version_id),
    schema_version label NOT NULL,
    sha256 text COLLATE "C" NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$' AND length(sha256) = 64),
    provider_refs jsonb NOT NULL CHECK (valid_provider_refs(provider_refs)),
    redaction text NOT NULL CHECK (redaction IN ('redacted', 'unredacted')),
    stored_at instant NOT NULL,
    expires_at instant NOT NULL,
    retention_days integer NOT NULL CHECK (retention_days > 0),
    lifecycle_bucket label NOT NULL CHECK (lifecycle_bucket = bucket),
    lifecycle_prefix label NOT NULL CHECK (starts_with(object_key, lifecycle_prefix)),
    versioning_enabled boolean NOT NULL CHECK (versioning_enabled),
    current_days integer NOT NULL CHECK (current_days = retention_days),
    noncurrent_days integer NOT NULL CHECK (noncurrent_days = retention_days),
    CHECK (expires_at - stored_at = retention_days * interval '24 hours')
);

-- Stable endpoint rows make relationship checks independent of later or concurrent writers.
CREATE FUNCTION evidence_graph.immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% records are immutable', TG_TABLE_NAME USING ERRCODE = 'check_violation';
END;
$$;
CREATE TRIGGER immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON evidence_graph.nodes
    FOR EACH STATEMENT EXECUTE FUNCTION evidence_graph.immutable();
CREATE TRIGGER immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON evidence_graph.edges
    FOR EACH STATEMENT EXECUTE FUNCTION evidence_graph.immutable();
CREATE TRIGGER immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON evidence_graph.bundles
    FOR EACH STATEMENT EXECUTE FUNCTION evidence_graph.immutable();

COMMIT;
