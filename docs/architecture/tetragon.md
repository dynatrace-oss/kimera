# Tetragon JSON exports

`read_export` reads a local UTF-8 JSON-lines file. It accepts the snake-case
[`GetEventsResponse` envelope][events] published with Tetragon v1.3.0.
Each record ends with a newline. The importer uses the existing `kimera[kev]`
extra required by the assessment module. It needs no kubeconfig, sensor,
subprocess or network connection.

## Read one workload

This example runs from the repository root with
`uv run python -m doctest docs/architecture/tetragon.md`.

```pycon
>>> from datetime import UTC, datetime, timedelta
>>> from pathlib import Path
>>> from kimera.container.assessment.multi_provider import assess_multi_provider
>>> from kimera.container.integrations.tetragon import ExportRequest, read_export
>>> start = datetime(2023, 10, 6, 22, 3, 57, tzinfo=UTC)
>>> request = ExportRequest(
...     environment="published-demo",
...     node="gke-john-632-default-pool-7041cac0-9s95",
...     family="process_exec",
...     workload="xwing",
...     start=start,
...     end=start + timedelta(seconds=1),
... )
>>> result = read_export(Path("tests/fixtures/tetragon/process-exec.jsonl"), request)
>>> result.events[0]["time"], result.capability.status
('2023-10-06T22:03:57.700326678Z', 'INCONCLUSIVE')
>>> report = assess_multi_provider(as_of=request.end, observations=result.observations)
>>> [(o.assertion, o.coverage, o.confidence) for o in report.observations]
[('PRESENT', 'PARTIAL', None), ('UNKNOWN', 'PARTIAL', None)]
>>> report.exploitability
'INCONCLUSIVE'
>>> from kimera.domain.provider_capabilities import CapabilityRequest, EvidenceKind, ProviderRegistry
>>> registry = ProviderRegistry([result.capability.descriptor])
>>> required = CapabilityRequest(
...     source="tetragon",
...     environment=request.environment,
...     required=frozenset({EvidenceKind.RUNTIME_EVENTS}),
... )
>>> registry.negotiate(required).coverage.value
'unavailable'

```

The caller binds the file to an environment. Tetragon does not authenticate
that binding. The reader matches the node and one process family exactly.
It can also match cluster name, namespace, workload name and kind, pod name,
and container name. Filters use the triggering process, never its parent.
Supported families are exec, exit, kprobe, tracepoint, uprobe, LSM and loader
with the native `process_` prefix.

The start time is inclusive. The end time is exclusive. Filters compare the
native nanoseconds against timezone-aware Python datetimes. `events` retains
the original timestamp string and native process, parent, pod, container,
workload and image fields. `Observation.observed_at` has microsecond precision.
The observation references the native `exec_id`, which identifies the process,
not the event. An event without `exec_id` stays in `events` with no positive
observation. A missing event time cannot be replaced with process start time.
Raw events can contain arguments and pod labels. They are not redacted.

## Capability and coverage

`probe_export(path, request, capabilities=None)` checks whether the local
regular file opens. It evaluates optional `Capabilities` supplied by the
caller for the export period, environment, node and cluster name. These
are recorded facts, not measurements on the importing machine.

`installed`, `version`, `kernel_release`, `btf`, `required_features` and
`enabled_families` can each be unknown. `required_features` records whether
the node met the feature requirements for the requested family. An empty
family set means none were enabled. An omitted set means unknown.
A missing file or a known incompatibility produces `UNAVAILABLE`. Incomplete
capability evidence produces `INCONCLUSIVE` and does not erase matching records.
A readable export alone never proves that the sensor covered an interval.

`ProviderRegistry([result.capability.descriptor])` negotiates the shared
`runtime_events` capability for this request. Only a supported probe advertises
it. An incomplete probe declares degraded health and no capabilities.
The descriptor version identifies the JSON schema. The producer version stays
in the supplied evidence. The registry key contains only source and environment,
so a probe for one node or family cannot establish support for another.

Positive observations have partial coverage. A gap or empty match adds an
`UNKNOWN` coverage observation. Neither `ABSENT` nor `NOT_OBSERVED` is emitted.
`result.gaps` names the causes. `result.request` retains selectors that the
assessment's scope cannot represent, including workload and cluster names.
Cluster names and pod names are not substituted for UIDs.

## Bounds and recovery

| Per import | Default | Maximum |
| --- | ---: | ---: |
| Bytes per record, including newline | 256 KiB | 1 MiB |
| Bytes read across all attempts | 4 MiB | 16 MiB |
| Records examined | 2,048 | 10,000 |
| Records per sliding second | 1,024 | 10,000 |
| Reopens | 2 | 4 |
| Initial backoff | 25 ms | 250 ms |

Selectors allow up to 256 characters. The window allows up to 31 days.
Malformed, oversized and out-of-scope records count toward the limits.
Backoff doubles to a maximum of one second per reopen.

A partial last line is retried from its start. The reader restarts at byte
zero after a detected replacement or truncation. It retains prior evidence
and suppresses duplicate JSON envelopes within the call. Distinct event
times remain distinct even if they project to the same Python datetime.
A clean end of file ends the import. There is no tailing or cross-call cursor.
A truncate-and-regrow operation between file checks can hide a rotation.
The reader cannot recover records missing from the export.

## Producer profile and fixtures

The [pinned installation FAQ][faq] specifies Linux 4.19 or later, matching
kernel BTF, and kernel features for the sensor. For kind on Linux, the
[upstream profile][kind] exposes the host `/proc` at `/procHost` in the node
and uses the same path for Tetragon. On macOS, the Linux VM running kind must
provide those kernel features. The offline importer does not need eBPF.
No live kind cluster, sensor installation or feature set was tested here.

`tests/fixtures/tetragon/process-exec.jsonl` is the [published execution
example][example] with JSON whitespace compacted. `upstream-events.jsonl`
contains the first two lines of [upstream test data][samples]. The first line
has no envelope timestamp. Both fixtures come from `cilium/tetragon` commit
`4a6643e71e2357324ab8ab73ecb7286d73e96ef8` (tag `v1.3.0`). The tag pins the
schema and examples. The JSON itself does not identify a producer version.

[events]: https://github.com/cilium/tetragon/blob/4a6643e71e2357324ab8ab73ecb7286d73e96ef8/api/v1/tetragon/events.proto
[faq]: https://github.com/cilium/tetragon/blob/4a6643e71e2357324ab8ab73ecb7286d73e96ef8/docs/content/en/docs/installation/faq.md
[kind]: https://github.com/cilium/tetragon/blob/4a6643e71e2357324ab8ab73ecb7286d73e96ef8/docs/content/en/docs/getting-started/install-k8s.md
[example]: https://github.com/cilium/tetragon/blob/4a6643e71e2357324ab8ab73ecb7286d73e96ef8/docs/content/en/docs/getting-started/execution.md
[samples]: https://github.com/cilium/tetragon/blob/4a6643e71e2357324ab8ab73ecb7286d73e96ef8/testdata/events.json
