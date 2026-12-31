---
title: Installation
description: Install the published Python package, install from source, or evaluate container and Helm deployment paths with their current limits.
audience: Users and operators installing Kimera for local, agent or in-cluster use
prerequisites:
  - Python 3.11 or later for local installation
  - uv or pipx for the recommended isolated install
  - kubectl access to an authorized cluster for cluster-facing commands
risk: Low for installation; later cluster-facing commands carry the risk stated on their pages
expected_result: The kimera and kimera-mcp commands are available locally, or a source checkout is ready for integration-tree evaluation
cleanup: Remove the uv or pipx tool environment, or delete the source checkout and its virtual environment
---

## Published Python package

Install the latest published package with `uv`:

```bash illustrative
uv tool install 'kimera[all]'
```

`pipx` is an equivalent isolated-install path:

```bash illustrative
pipx install 'kimera[all]'
```

Verify the console scripts:

```bash illustrative
kimera --help
kimera-mcp --help
```

PyPI published `kimera` 0.4.6 when checked on 2026-12-23. That wheel contains the CLI, MCP server, technique engine, validators, remediation generation and Dynatrace enrichment. It does not contain the integration-tree environment guard, `kimera-evidence-mcp`, evidence graph or the newer provider readers.

## Optional extras

Published 0.4.6 provides only `llm`, `litellm`, `mcp-server` and `all`. This integration tree adds the experimental `kev` extra; it is not installable from the published 0.4.6 wheel.

| Extra | Contents |
|---|---|
| `llm` | Anthropic SDK support for remediation and exploit generation |
| `litellm` | Multi-provider model backend for non-Anthropic model identifiers |
| `mcp-server` | `kimera-mcp` dependencies |
| `kev` | Experimental offline KEV and EPSS validation dependencies in this integration tree |
| `all` | All extras defined by the selected package version |

Install several extras by comma-separating them, for example `uv tool install 'kimera[llm,mcp-server]'`.

## Source installation for this integration tree

The integration tree reports Python package version 0.4.5 in `pyproject.toml` and carries unreleased changes. Use a source install only when evaluating those changes:

```bash illustrative
git clone https://github.com/dynatrace-oss/kimera
cd kimera
uv sync --locked --all-extras
uv run kimera --help
```

A source checkout is not a released artifact. Experimental surfaces must keep that label in downstream documentation and demonstrations.

## Kubernetes compatibility

CI tests the Python package on Python 3.11, 3.12 and 3.13. No measured Kubernetes version matrix exists for the Python CLI or MCP client in this tree. Use a test cluster supported by the installed Kubernetes client and the cluster provider. The separate experimental CRD schemas have a measured floor of Kubernetes 1.30 and are envtested on 1.30.3 and 1.35.0; see [Lifecycle API](/kimera/reference/lifecycle-api/).

For a disposable local target, [Getting started](/kimera/tutorials/getting-started/) uses kind. The cluster still requires authorization because Kimera can execute real techniques.

## Container image and Helm chart

The repository contains a Dockerfile for local evaluation:

```bash illustrative
docker build -t kimera:local .
docker run --rm -v ~/.kube:/app/.kube:ro kimera:local -n target-namespace assess
```

No image-publish workflow exists in this tree, and the Helm chart default tag `3.0.0` does not match the Python package version. Do not treat `ghcr.io/dynatrace-oss/kimera:3.0.0` as a verified current release image. In-cluster evaluation requires building and publishing an image to a registry the cluster can pull, then setting `image.repository` and `image.tag` explicitly. The chart's server mode is not a working in-cluster access path by default because the server binds to loopback; see [Helm values](/kimera/reference/helm/) before using it.

## MCP server installation

The `mcp-server` extra supplies `kimera-mcp`. The server normally starts through an MCP client over stdio. [Connect an agent](/kimera/tutorials/connect-an-agent/) gives the client configuration and explains why the HTTP transport has no authentication.
