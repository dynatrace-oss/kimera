---
title: Connect an agent
description: This page covers agent connections.
---

The MCP server exposes Kimera's techniques to an AI agent over two transports: stdio for a local client, and streamable HTTP for a remote one. The `mcp-server` extra provides the `kimera-mcp` entry point.

## stdio transport

stdio is the default and suits a local client such as Claude Desktop or Cursor:

```bash
kimera-mcp
```

Claude Desktop reads its servers from a JSON config:

```json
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

```bash
kimera-mcp --http
```

The server configures no authentication. Over HTTP, any client that reaches the endpoint can call every tool, so bind it to a trusted network rather than a public one. In-cluster, the Helm chart runs this transport behind a ClusterIP Service on port 8000, though the server's default listen host leaves that path unverified; see [Helm values](/kimera/reference/helm/), [CI with the Helm Job](/kimera/guides/ci-helm-job/) and the [safety model](/kimera/concepts/safety-model/).

## What the agent sees

The server registers seven tools, listed in [MCP tools](/kimera/reference/mcp-tools/), and sends the agent short usage guidance in its server instructions. Destructive techniques default to a dry run; the agent requests a live run only when the operator instructs it. The [safety model](/kimera/concepts/safety-model/) states the guarantees that hold regardless of what the agent requests.
