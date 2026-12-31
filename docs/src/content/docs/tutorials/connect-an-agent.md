---
title: Connect an agent
description: "Connect a local or remote MCP client to the Kimera server and understand its authentication boundary."
audience: "Users exposing Kimera tools to an AI agent"
prerequisites:
  - "Kimera installed with the mcp-server extra"
  - "An MCP client such as Claude Desktop or Cursor"
  - "Authorization for every cluster the server can reach"
risk: "Medium; server setup is local, but HTTP exposure lets any reachable client invoke tools including mutating techniques"
expected_result: "The MCP client lists the seven Kimera tools and uses dry-run defaults unless explicitly overridden"
cleanup: "Stop the server process and remove client configuration when the integration is no longer needed"
---

The MCP server exposes Kimera's techniques to an AI agent over two transports: stdio for a local client, and streamable HTTP for a remote one. The `mcp-server` extra provides the `kimera-mcp` entry point.

## stdio transport

stdio is the default and suits a local client such as Claude Desktop or Cursor:

```bash illustrative
kimera-mcp
```

Claude Desktop reads its servers from a JSON config:

```json illustrative
{
  "mcpServers": {
    "kimera": {
      "command": "uvx",
      "args": ["--from", "kimera[mcp-server]", "kimera-mcp"]
    }
  }
}
```

## HTTP transport

Pass `--http` to serve over streamable HTTP, for a remote agent or a CI runner:

```bash illustrative
kimera-mcp --http
```

The server configures no authentication. Over HTTP, any client that reaches the endpoint can call every tool, so bind it to a trusted network rather than a public one. In-cluster, the Helm chart runs this transport behind a ClusterIP Service on port 8000, but the server binds to `127.0.0.1` by default and neither the chart nor the CLI supplies a listen-host override. That ClusterIP path is not a working default; see [Helm values](/kimera/reference/helm/), [CI with the Helm job](/kimera/how-to/ci-helm-job/) and the [safety model](/kimera/explanation/safety-model/).

## What the agent sees

The server registers seven tools, listed in [MCP tools](/kimera/reference/mcp-tools/), and sends the agent short usage guidance in its server instructions. `attempt_technique` defaults to a dry run; the agent requests a live run only when the operator instructs it. The [safety model](/kimera/explanation/safety-model/) states the guarantees that hold regardless of what the agent requests.
