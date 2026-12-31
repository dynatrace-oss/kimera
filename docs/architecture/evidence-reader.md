# Read a saved assessment through MCP

`kimera-evidence-mcp` serves a redacted view of one local `MultiProviderAssessment.model_dump_json()` snapshot. The operator grants access by choosing the file and giving a client the process’s stdio pipes. The reader opens the snapshot once. Client identity, capabilities and tool annotations do not grant access to another file, tenant or cluster.

## Example

From the repository root, with the locked dependencies in the local uv cache:

```sh
uv sync --offline --frozen --all-extras
uv run --offline --no-sync kimera-evidence-mcp \
  --snapshot tests/fixtures/evidence_mcp/assessment.json --max-bytes 8192 <<'JSON'
{"jsonrpc":"2.0","id":"req-42","method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}},"name":"list-records","arguments":{"collection":"findings"}}}
JSON
```

The fixture returns one image finding with `matchCount: 1` and `kev: "listed"`. The assessment is `PARTIAL`. Workload exploitability remains `INCONCLUSIVE`.

## Read operations

The packaged [manifest](../../src/kimera/evidence_mcp/manifest.json) pins [MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/lifecycle). `server/discover` advertises `tools` and `resources`. Each request needs the revision and client capabilities in `params._meta`, even after discovery. A missing field returns `-32602`. An unsupported date-form revision returns `-32022` and the supported revision. There is no `initialize` handshake.

- `list-records` takes `collection` (`findings`, `evidence` or `workloads`) and an optional `cursor`. Its `structuredContent` contains `records`, `availability`, `exploitability` and, on a nonfinal page, `nextCursor`.
- `get-record` takes an `id` from that snapshot. Its `structuredContent` contains the record itself.
- `resources/list` returns each record’s URI and ID. `resources/read` returns the same record as `application/json` text. There are no resource templates.

Findings distinguish image findings from provider assertions. Evidence records show the assertion, coverage, confidence, freshness at the saved cutoff and any conflict. A missing confidence is `null`, not zero. Saved provider reads have a separate coverage record even if they yielded no observations. Digest matches and observation scopes appear separately in `workloads`. `findingId` and `workloadId` link records only where the snapshot supplies a relationship.

IDs identify records within this snapshot only. No raw identifiers, query text, image names, explanations or telemetry enter the response. Unknown enum values become `UNKNOWN`. Malformed snapshot structure can stop startup. The reader does not authenticate the producer or verify its assertions.

## Limits

`--max-bytes` accepts 1,024 to 1,048,576 bytes and defaults to 8,192. The limit includes the JSON-RPC envelope, escaped text, correlation ID and newline. Lists return whole records. A cursor resumes the same list in the same process. No cursor means the list is complete, including when it is empty.

An item that cannot fit returns an error. A shorter correlation ID or a larger launch-time budget may allow it to fit. An ID too large for the error itself gets a null-ID error. Lists and resource reads return `ttlMs: 0` and `cacheScope: "private"`.

The snapshot limit is 8 MiB and 20,000 projected records. Input frames over 64 KiB are discarded through their newline. The process exits on EOF. It does not import the existing `kimera-mcp` server, run commands or query providers.
