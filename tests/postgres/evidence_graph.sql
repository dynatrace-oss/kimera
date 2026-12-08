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

\set ON_ERROR_STOP on
BEGIN;
SET LOCAL search_path = pg_temp, evidence_graph, pg_catalog;
SET LOCAL TIME ZONE 'America/New_York';

CREATE TEMP VIEW sample_node AS SELECT
    'revision-17'::label AS node_id, 'workload'::node_kind AS kind, 'kubernetes'::label AS source,
    'cluster-east'::label AS environment, 'Deployment'::label AS native_kind, 'ledger-uid'::label AS native_id,
    'ledger'::label AS display_name, 'east'::label AS cluster, 'ledger-uid'::label AS workload_uid,
    '17'::label AS rollout_revision, 'v1'::label AS source_version, '2026-03-08 06:00Z'::instant AS observed_at,
    '2026-03-08 06:00Z'::instant AS valid_from, '2026-03-08 07:00Z'::instant AS valid_until,
    1::confidence AS confidence;
CREATE FUNCTION pg_temp.add_node(patch jsonb) RETURNS void LANGUAGE sql AS $$
    INSERT INTO nodes (node_id, kind, source, environment, native_kind, native_id, display_name, cluster,
                       workload_uid, rollout_revision, source_version, observed_at, valid_from, valid_until, confidence)
    SELECT n.* FROM sample_node s CROSS JOIN LATERAL jsonb_populate_record(s, patch) n
$$;
CREATE TEMP VIEW sample_edge AS SELECT
    'link-kubernetes'::label AS edge_id, 'observed_workload'::edge_kind AS kind,
    'pod'::label AS source_id, 'revision-17'::label AS target_id, 'kubernetes'::label AS source,
    'v1'::label AS source_version, '2026-03-08 06:00Z'::instant AS observed_at,
    '2026-03-08 06:00Z'::instant AS valid_from, '2026-03-08 07:00Z'::instant AS valid_until,
    1::confidence AS confidence;
CREATE FUNCTION pg_temp.add_edge(patch jsonb) RETURNS void LANGUAGE sql AS $$
    INSERT INTO edges (edge_id, kind, source_id, target_id, source, source_version, observed_at, valid_from,
                       valid_until, confidence)
    SELECT e.* FROM sample_edge s CROSS JOIN LATERAL jsonb_populate_record(s, patch) e
$$;
CREATE TEMP VIEW sample_bundle AS SELECT
    'run'::label AS run_id, 's3'::text AS storage_type, 'audit-evidence'::label AS bucket,
    'evidence/run/report.json'::label AS object_key, 'version-7'::label AS version_id, 'v1'::label AS schema_version,
    repeat('4d', 32) AS sha256, '[{"source":"dynatrace","environment":"tenant-east","kind":"HOST","native_id":"H7"}]'::jsonb AS provider_refs,
    'redacted'::text AS redaction, '2026-03-07 12:00-05'::instant AS stored_at,
    '2026-03-14 13:00-04'::instant AS expires_at, 7::integer AS retention_days,
    'audit-evidence'::label AS lifecycle_bucket, 'evidence/'::label AS lifecycle_prefix, true AS versioning_enabled,
    7::integer AS current_days, 7::integer AS noncurrent_days;
CREATE FUNCTION pg_temp.add_bundle(patch jsonb) RETURNS void LANGUAGE sql AS $$
    INSERT INTO bundles (run_id, storage_type, bucket, object_key, version_id, schema_version, sha256, provider_refs,
                         redaction, stored_at, expires_at, retention_days, lifecycle_bucket, lifecycle_prefix,
                         versioning_enabled, current_days, noncurrent_days)
    SELECT b.* FROM sample_bundle s CROSS JOIN LATERAL jsonb_populate_record(s, patch) b
$$;

SELECT pg_temp.add_node(patch) FROM jsonb_array_elements('[
    {},
    {"node_id":"pod","kind":"container","native_kind":"Pod","native_id":"pod-17"},
    {"node_id":"trivy","kind":"vulnerability","source":"trivy","native_kind":"Report","native_id":"report-701"},
    {"node_id":"kubescape","kind":"finding","source":"kubescape","native_kind":"Report","native_id":"report-701"},
    {"node_id":"falco","kind":"runtime_event","source":"falco","native_kind":"Event","native_id":"88"},
    {"node_id":"dt","kind":"dynatrace_entity","source":"dynatrace","environment":"tenant-east","native_kind":"HOST","native_id":"H7"},
    {"node_id":"other-tenant","kind":"dynatrace_entity","source":"dynatrace","environment":"tenant-west","native_kind":"HOST","native_id":"H7"},
    {"node_id":"revision-18","rollout_revision":"18","observed_at":"2026-03-08T07:00Z","valid_from":"2026-03-08T07:00Z","valid_until":null},
    {"node_id":"pod-18","kind":"container","rollout_revision":"18","observed_at":"2026-03-08T07:00Z","valid_from":"2026-03-08T07:00Z","valid_until":null},
    {"node_id":"replacement","workload_uid":"changed-uid"},
    {"node_id":"other-cluster","cluster":"west"},
    {"node_id":"other-revision","rollout_revision":"16"},
    {"node_id":"unresolved","kind":"container","rollout_revision":null},
    {"node_id":"short","kind":"container","valid_until":"2026-03-08T06:30Z"},
    {"node_id":"late","kind":"container","observed_at":"2026-03-08T07:00Z","valid_until":null},
    {"node_id":"image","kind":"image","cluster":null,"workload_uid":null,"rollout_revision":null},
    {"node_id":"package","kind":"package","cluster":null,"workload_uid":null,"rollout_revision":null},
    {"node_id":"run","kind":"validation_run","cluster":null,"workload_uid":null,"rollout_revision":null}
]') AS patches(patch);
SELECT pg_temp.add_edge(patch) FROM jsonb_array_elements('[
    {},
    {"edge_id":"link-trivy","source_id":"trivy","source":"trivy"},
    {"edge_id":"link-kubescape","source_id":"kubescape","source":"kubescape"},
    {"edge_id":"link-falco","source_id":"falco","source":"falco"},
    {"edge_id":"link-dt","source_id":"dt","source":"dynatrace"},
    {"edge_id":"open","source_id":"pod-18","target_id":"revision-18","observed_at":"2026-03-08T07:00Z","valid_from":"2026-03-08T07:00Z","valid_until":null},
    {"edge_id":"image-package","kind":"contains","source_id":"image","target_id":"package"}
]') AS patches(patch);
SELECT pg_temp.add_bundle('{}');
DO $$
BEGIN
    IF (SELECT count(DISTINCT n.source) FROM edges e JOIN nodes n ON n.node_id = e.source_id
        WHERE e.target_id = 'revision-17') <> 5
       OR (SELECT count(DISTINCT source) FROM nodes WHERE native_id = 'report-701') <> 2
       OR (SELECT count(DISTINCT environment) FROM nodes WHERE native_id = 'H7') <> 2
       OR (SELECT count(*) FROM edges WHERE edge_id = 'open' AND valid_until IS NULL) <> 1
       OR (SELECT count(*) FROM bundles WHERE version_id = 'version-7' AND run_id = 'run') <> 1 THEN
        RAISE EXCEPTION 'positive writes did not preserve the provider observations and run bundle';
    END IF;
END;
$$;

CREATE FUNCTION pg_temp.must_reject(statement text, expected text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    BEGIN
        EXECUTE statement;
    EXCEPTION WHEN OTHERS THEN
        IF SQLSTATE <> expected THEN RAISE; END IF;
        RETURN;
    END;
    RAISE EXCEPTION 'expected SQLSTATE %, write succeeded: %', expected, statement;
END;
$$;

SELECT pg_temp.must_reject('SELECT pg_temp.add_node(''{}'')', '23505');
SELECT pg_temp.must_reject('SELECT pg_temp.add_edge(''{}'')', '23505');
SELECT pg_temp.must_reject('SELECT pg_temp.add_bundle(''{}'')', '23505');
SELECT pg_temp.must_reject(format('SELECT pg_temp.add_node(%L)', patch || '{"node_id":"bad"}'::jsonb), state)
FROM (VALUES
    ('{"kind":"typo"}'::jsonb, '22P02'), ('{"confidence":"NaN"}', '23514'), ('{"source":" "}', '23514'),
    ('{"confidence":-0.01}', '23514'), ('{"observed_at":"infinity"}', '23514'),
    ('{"valid_until":"2026-03-08T06:00Z"}', '23514'), ('{"source_version":null}', '23502'),
    ('{"cluster":null}', '23514')
) AS bad(patch, state);
SELECT pg_temp.must_reject(format('SELECT pg_temp.add_edge(%L)', patch || '{"edge_id":"bad"}'::jsonb), '23514')
FROM jsonb_array_elements('[
    {"source_id":"unresolved"}, {"source_id":"missing"}, {"target_id":"missing"}, {"source_id":"revision-17"},
    {"target_id":"replacement"}, {"target_id":"other-cluster"}, {"target_id":"other-revision"},
    {"target_id":"revision-18"}, {"target_id":"image"}, {"kind":"contains"},
    {"kind":"reports","source_id":"revision-17","target_id":"package"},
    {"observed_at":"2026-03-08T07:00Z"}, {"valid_until":null}, {"valid_from":"2026-03-08T05:59Z"},
    {"source_id":"short"}, {"source_id":"late"}, {"confidence":1.1}
]') AS bad(patch);
SELECT pg_temp.must_reject(format('SELECT pg_temp.add_bundle(%L)', '{"version_id":"fresh"}'::jsonb || patch), state)
FROM (VALUES
    ('{"run_id":"missing"}'::jsonb, '23503'), ('{"run_id":"image"}', '23503'),
    ('{"version_id":null}', '23502'), ('{"version_id":"null"}', '23514'), ('{"version_id":" "}', '23514'),
    ('{"retention_days":null}', '23502'), ('{"retention_days":0}', '23514'), ('{"current_days":8}', '23514'),
    ('{"noncurrent_days":8}', '23514'), ('{"versioning_enabled":false}', '23514'),
    ('{"lifecycle_prefix":"other/"}', '23514'), ('{"lifecycle_bucket":"other"}', '23514'),
    ('{"expires_at":"2026-03-14T12:00:00-04:00"}', '23514'), ('{"sha256":"bad"}', '23514'),
    ('{"provider_refs":[]}', '23514'), ('{"provider_refs":[{"native_id":"H7"}]}', '23514'),
    ('{"provider_refs":[{"source":3,"environment":"dt","kind":"HOST","native_id":"H7"}]}', '23514'),
    ('{"redaction":"unknown"}', '23514')
) AS bad(patch, state);

SELECT pg_temp.must_reject(command, '23514') FROM (VALUES
    ('UPDATE nodes SET rollout_revision = ''changed'' WHERE node_id = ''pod'''),
    ('UPDATE nodes SET valid_until = valid_from WHERE node_id = ''revision-17'''),
    ('DELETE FROM nodes WHERE node_id = ''revision-17'''),
    ('UPDATE edges SET target_id = ''replacement'' WHERE edge_id = ''link-kubernetes'''),
    ('DELETE FROM edges WHERE edge_id = ''link-kubernetes'''),
    ('UPDATE bundles SET version_id = ''new'' WHERE run_id = ''run'''),
    ('DELETE FROM bundles WHERE run_id = ''run'''),
    ('TRUNCATE nodes, edges, bundles')
) AS bad(command);

ROLLBACK;
