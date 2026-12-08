---
title: Install
description: This page covers installation.
---

Kimera ships on PyPI. Install it with `uv` or `pipx`:

```bash
uv tool install 'kimera[all]'            # or: pipx install 'kimera[all]'
uvx --from 'kimera[all]' kimera --help   # one-shot, no install
```

## Prerequisites

- Python 3.11 or later. Versions 3.11, 3.12 and 3.13 are tested.
- A Kubernetes cluster at version 1.24 or later, with `kubectl` configured. For a throwaway cluster, see [lab cluster](/kimera/getting-started/lab-cluster/).

## Optional extras

The base package is small; most features live behind extras:

- `llm` — remediation and exploit generation through the Anthropic SDK.
- `litellm` — a proxied model backend for non-Anthropic models.
- `mcp-server` — the MCP server entry point, `kimera-mcp`.
- `kev` — a Python API for checking imported Trivy findings against a cached CISA Known Exploited Vulnerabilities catalog. Install it in a project with `uv add 'kimera[kev]'`. No cluster is needed.
- `all` — every extra above.

List more than one in the brackets, for example `uv tool install 'kimera[llm,mcp-server]'`.

## Run in a container

The repository builds a container image, published as `ghcr.io/dynatrace-oss/kimera`. Mount a kubeconfig read-only to run the CLI against a cluster:

```bash
docker build -t kimera .
docker run --rm -v ~/.kube:/home/kimera/.kube:ro kimera -n my-app assess
```

For an in-cluster deployment, use the [Helm chart](/kimera/reference/helm/).

## From source

To work on Kimera itself, clone the repository and sync with `uv`:

```bash
git clone https://github.com/dynatrace-oss/kimera
cd kimera
uv sync --all-extras
```

The [contribution guide](/kimera/contribution-guide/) covers the test, lint and type gates.
