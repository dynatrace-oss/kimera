---
title: Overview
description: What Kimera is, how an agent drives it over MCP, and the four outcomes a technique reports.
---

Kimera is a Kubernetes security-testing toolkit that exposes attack techniques as [Model Context Protocol](https://modelcontextprotocol.io/) tools. An AI agent connects to the Kimera MCP server, plans an attack path from MITRE ATT&CK techniques, runs each step against a target cluster, and reports whether each step succeeded or was blocked. The same techniques run from the `kimera` command-line interface. Run it only against clusters covered by [authorized use](/kimera/authorized-use/).

![Kimera overview: an AI agent calls the seven kimera-mcp tools; the technique engine runs 40 techniques in eight phases under five safety controls, tests six kinds of defense, and reports each outcome as succeeded, blocked, not attempted or dry run.](../../assets/diagrams/overview.svg)

## How it works

The MCP server exposes seven tools, documented in [MCP tools](/kimera/reference/mcp-tools/). An agent calls `list_techniques` to see what is available, `enumerate_attack_surface` and `assess_target` to map a namespace and its misconfigurations, `attempt_technique` to run one technique, and `validate_defense` to test whether a control blocks an attack.

Every technique is a YAML file under `src/kimera/config/techniques/`, registered in `registry.yaml`. The technique engine loads these definitions and runs each one in a target pod (`exec` mode) or through direct Kubernetes API calls (`api` mode). Evidence markers in the YAML decide what counts as success. The [technique model](/kimera/concepts/technique-model/) describes the format, and the [technique catalog](/kimera/reference/techniques/) lists every technique with its ATT&CK mapping.

## Outcome vocabulary

A technique run reports one of four outcomes:

- **Succeeded** — the technique achieved what its definition counts as success.
- **Blocked** — the technique did not succeed. This is evidence of a working control only when the run was live (`dry_run` false) and the evidence shows the denial; on its own it is not proof that a defense caught the attack.
- **Not attempted** — the technique declared an operation this build cannot perform. Nothing stopped it; it never ran.
- **Dry run** — the technique reports what it would do without touching the cluster. MCP `attempt_technique` defaults to it; the CLI does not. The [safety model](/kimera/concepts/safety-model/) lists which entry points default to a dry run.

These four stay distinct on purpose: a not-attempted operation reported as blocked would read as a working control to anyone measuring detection coverage. The [outcomes](/kimera/concepts/outcomes/) page defines each one and how the summary line (`SUCCESS`, `NOT_ATTEMPTED`, `BLOCKED`) maps to the result fields.
