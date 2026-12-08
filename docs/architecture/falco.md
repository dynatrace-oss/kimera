# Read retained Falco alerts

`read_falco_events` reads local, uncompressed Falco JSON lines for one Kubernetes Pod UID.
Pass each retained segment explicitly, including rotated files. No Falco process, cluster
connection or historical query backend is needed.

## Read a file

Install `kimera[kev]` when using the wheel. The shared assessment imports KEV validation.
From the repository root, run `uv run --extra kev python -m doctest docs/architecture/falco.md`
to replay the benign inventory fixture. The ruleset and workload names are illustrative.

```pycon
>>> from datetime import UTC, datetime, timedelta
>>> from pathlib import Path
>>> from kimera.container.assessment.multi_provider import assess_multi_provider
>>> from kimera.container.integrations.falco import FalcoRequest, RetainedFile, read_falco_events
>>> start = datetime(2026, 1, 1, tzinfo=UTC)
>>> request = FalcoRequest(
...     cluster_uid="cluster-east",
...     namespace="library",
...     pod_uid="ebb5eda2-784b-4881-900c-627c8dc270da",
...     start=start,
...     end=start + timedelta(minutes=1),
... )
>>> segment = RetainedFile(
...     path=Path("tests/fixtures/falco/inventory.jsonl"),
...     cluster_uid="cluster-east",
...     falco_version="0.40.0",
...     rules_version="inventory/1",
...     driver_schema_version="3.5.0",
...     run_id="collector-run-1",
... )
>>> result = read_falco_events(request, [segment])
>>> (alert,) = result.alerts
>>> alert.rule, alert.event_time, alert.copies[0].line
('Inventory heartbeat', '2026-01-01T00:00:00.000000001Z', 1)
>>> report = assess_multi_provider(as_of=datetime.now(UTC), observations=result.observations)
>>> report.observations[0].assertion, report.availability, report.exploitability
('PRESENT', 'PARTIAL', 'INCONCLUSIVE')

```

## Source fields and versions

The [Falco 0.40.0 JSON formatter](https://github.com/falcosecurity/falco/blob/ce4b4408988dc0be4aaff4bb06aa184ee1f14da3/userspace/engine/formats.cpp)
writes `source`, `hostname`, `rule`, `priority`, `time` and `output_fields`.
The [file sink](https://github.com/falcosecurity/falco/blob/ce4b4408988dc0be4aaff4bb06aa184ee1f14da3/userspace/falco/outputs_file.cpp)
appends a newline after each message. The reader accepts `syscall` alerts and recognizes
[internal syscall drop notices](https://github.com/falcosecurity/falco/blob/ce4b4408988dc0be4aaff4bb06aa184ee1f14da3/userspace/falco/event_drops.cpp).

- Match the segment's independently recorded cluster UID and the native
  [`output_fields["k8s.ns.name"]` and `output_fields["k8s.pod.uid"]`](https://github.com/falcosecurity/libs/blob/22be2498e0f73f0964251ecbb89e268f4a444bc1/userspace/libsinsp/sinsp_filtercheck_k8s.cpp).
  Runtime metadata can arrive after the event. Missing values cannot establish a match.
  A Pod name, hostname or container name cannot replace a Pod UID.
- Filter on top-level `time` in `[start, end)`. Preserve its nine fractional digits.
  The shared observation uses Python's microsecond precision.
  If present, the numeric [`evt.time`, `evt.time.iso8601` and `evt.rawtime`](https://github.com/falcosecurity/libs/blob/22be2498e0f73f0964251ecbb89e268f4a444bc1/userspace/libsinsp/sinsp_filtercheck_gen_event.cpp)
  fields must agree with `time` in epoch nanoseconds.
- `evt.num` is the [inspector's event counter](https://github.com/falcosecurity/libs/blob/22be2498e0f73f0964251ecbb89e268f4a444bc1/userspace/libsinsp/sinsp.cpp).
  Supply a unique `run_id` per capture session. Across files, only identical parsed alerts with
  the same run, host, counter and version metadata merge. Otherwise, a file generation and byte
  offset identify a retained occurrence. Separate occurrences can remain unresolved.
- Supply `falco_version` and `driver_schema_version` from the saved
  [producer version inventory](https://github.com/falcosecurity/falco/blob/ce4b4408988dc0be4aaff4bb06aa184ee1f14da3/userspace/falco/versions_info.cpp).
  `rules_version` identifies the loaded rule bundle or its digest, including local rules.
  These values are not alert properties. `result.formatter_revision` identifies the JSON format pin.
  The driver schema describes syscall records, not the alert envelope. The pinned release uses
  [libs 0.20.0](https://github.com/falcosecurity/falco/blob/ce4b4408988dc0be4aaff4bb06aa184ee1f14da3/cmake/modules/falcosecurity-libs.cmake)
  and defaults to [driver 8.0.0](https://github.com/falcosecurity/falco/blob/ce4b4408988dc0be4aaff4bb06aa184ee1f14da3/cmake/modules/driver.cmake)
  with [schema 3.5.0](https://github.com/falcosecurity/libs/blob/8.0.0%2Bdriver/driver/SCHEMA_VERSION).
  Missing or unsupported producer versions do not establish attribution.

## Delivery and limits

Keep each file bound to its capture metadata. Supply `arrivals={line_number: timestamp}` only if
a collector recorded receipt of that line. A copy retains the line's SHA-256 without its newline.
`delivery_delay_ns` subtracts native event time from that receipt. Neither file modification time
nor the adapter's `collected_at` is an arrival timestamp.

Use `retained_from` and `retained_until` for each segment's half-open event-time coverage.
`flushed_through` is the exclusive event-time watermark for delivered records, **not** the last
alert time. `buffered` describes the producer. `dropped_events` counts losses over the segment,
including capture and output-queue drops. Supply zero only with evidence for both.
Internal notices provide a drop count and report time but no prior counter-sample time.
`retention_gap` identifies holes between known retained windows. `retention_unverified`
marks intervals that missing files or unknown windows could cover.

`ReadLimits` defaults to 32 files, 8 MiB total, 10,000 physical lines and 256 KiB per line
including the newline. Invalid and out-of-scope lines consume the budget. The reader checks the
open descriptor and path for changes. A short read, rotation, incomplete line or parsing limit
leaves earlier attributed alerts available with partial coverage.

`result.provider` declares only `runtime_events`. Health and coverage describe the supplied files,
not every producer in a cluster. An empty selection makes no negative security claim.
An observed alert is evidence of a rule match, not a CVE or a verdict on exploitability.
