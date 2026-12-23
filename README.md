<p align="center">
  <a href="https://dynatrace-oss.github.io/kimera/"><img src="https://raw.githubusercontent.com/dynatrace-oss/kimera/main/docs/src/assets/brand/kimera_logo.png" alt="Kimera" width="400"></a><br>
  <em>AI-agent-driven Kubernetes penetration testing via MCP</em>
</p>

[![PyPI](https://img.shields.io/pypi/v/kimera.svg)](https://pypi.org/project/kimera/)
[![CI](https://github.com/dynatrace-oss/kimera/actions/workflows/ci.yml/badge.svg)](https://github.com/dynatrace-oss/kimera/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](https://github.com/dynatrace-oss/kimera/blob/main/LICENSE)
[![Docs](https://img.shields.io/badge/docs-dynatrace--oss.github.io-blue)](https://dynatrace-oss.github.io/kimera/)

> **Note:** This product is not officially supported by Dynatrace.

Kimera is a Kubernetes security-testing toolkit. It exposes attack techniques mapped to MITRE ATT&CK as [MCP](https://modelcontextprotocol.io/) tools and `kimera` CLI commands, and it assesses workloads against CIS Kubernetes Benchmark checks. For each technique run, Kimera reports whether it succeeded, was blocked or was not attempted, with the evidence it observed.

> **Authorized use only.** Kimera executes real attack techniques, such as service-account token theft and privilege escalation, against live clusters. It runs only on clusters the operator owns or has explicit, written permission to test, and never on production, public or third-party infrastructure without that authorization. Users assume all liability. The [authorized-use page](https://dynatrace-oss.github.io/kimera/authorized-use/) lists the entry points that change a cluster.

[![Kimera overview](https://raw.githubusercontent.com/dynatrace-oss/kimera/main/docs/src/assets/diagrams/overview.png)](https://dynatrace-oss.github.io/kimera/overview/)

## Getting started

Kimera needs Python 3.11 or later and a Kubernetes cluster at 1.24 or later with `kubectl` configured. The `all` extra installs the MCP server (`mcp-server`), LLM remediation (`llm`) and a proxied model backend (`litellm`):

```bash
uv tool install 'kimera[all]'      # or: pipx install 'kimera[all]'
```

An MCP client such as Claude Desktop starts the server over stdio with this configuration:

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

A read-only first scan checks every deployment in a namespace and prints a JSON report:

```bash
kimera -n target-namespace assess --json
```

- [Install](https://dynatrace-oss.github.io/kimera/getting-started/install/)
- [Lab cluster](https://dynatrace-oss.github.io/kimera/getting-started/lab-cluster/)
- [Connect an agent](https://dynatrace-oss.github.io/kimera/getting-started/connect-an-agent/)
- [First assessment](https://dynatrace-oss.github.io/kimera/getting-started/first-assessment/)
- [Revert changes](https://dynatrace-oss.github.io/kimera/getting-started/revert/)

## What Kimera guarantees

1. **MCP previews by default.** The MCP `attempt_technique` tool defaults to `dry_run=True`. An exec-mode technique returns its probe script without running it, and an API-mode technique lists the calls it would make. The CLI has no such default. See [Dry run on the MCP server](https://dynatrace-oss.github.io/kimera/concepts/safety-model/#dry-run-on-the-mcp-server).
2. **Admission checks persist nothing.** Admission validation submits each test pod with server-side dry run (`dry_run="All"`). The pod passes through every admission webhook and is never stored. See [Server-side dry run](https://dynatrace-oss.github.io/kimera/concepts/safety-model/#server-side-dry-run-for-admission-checks).
3. **Probe pods have a deadline.** The network-policy probe pod sets `activeDeadlineSeconds: 300`, and Kimera deletes it when the tests end. If Kimera exits first, Kubernetes stops the containers after 300 seconds and the Pod object stays until it is deleted. See [Probe-pod deadline](https://dynatrace-oss.github.io/kimera/concepts/safety-model/#probe-pod-deadline).
4. **CLI changes are journaled for revert.** Vulnerability injections, `kimera apply` and `kimera generate --apply` are recorded in `.kimera-state.json` in the working directory, and `kimera revert` undoes them. MCP `attempt_technique` and `kimera technique run` record nothing. See [Operation journal and revert](https://dynatrace-oss.github.io/kimera/concepts/safety-model/#operation-journal-and-revert).
5. **An opt-in guard pins mutations to an authorized environment.** With an explicit environment profile, every mutation first passes a fail-closed preflight that verifies the cluster, namespace, caller identity, permissions and Dynatrace tenant freshness, and cleanup is verified against a pre-experiment baseline before the environment unlocks. The profile can additionally require a signed approval artifact before a run opens. Without a profile, nothing changes. See [Authorized environment profiles](https://dynatrace-oss.github.io/kimera/reference/configuration/#authorized-environment-profiles).
6. **A noise budget over MCP.** The `noise_budget` argument of `attempt_technique` refuses a technique whose registry noise label exceeds the budget. The default, `aggressive`, refuses nothing. See [Noise budget](https://dynatrace-oss.github.io/kimera/concepts/noise-budget/).
7. **Outcomes stay separate.** Each result carries `success`, `dry_run` and `not_attempted` as separate fields, so an operation Kimera cannot perform is reported as not attempted. A `BLOCKED` summary means only that the technique did not succeed. See [Outcomes](https://dynatrace-oss.github.io/kimera/concepts/outcomes/).

Technique parameters are not validated or quoted, and the MCP server has no authentication. The [safety model](https://dynatrace-oss.github.io/kimera/concepts/safety-model/#known-defect-technique-parameters-are-not-validated) states these limits.

## Techniques

`scripts/gen_technique_catalog.py` generates this table from the technique registry. The [technique catalog](https://dynatrace-oss.github.io/kimera/reference/techniques/) lists each technique with its ATT&CK ID, noise level and mode.

<!-- BEGIN:phases -->

| Phase | Count | Technique IDs |
| --- | --- | --- |
| reconnaissance | 10 | `R1`, `R2`, `R3`, `R4`, `R5`, `R6`, `R7`, `R8`, `R9`, `R10` |
| credential-access | 6 | `C1`, `C2`, `C3`, `C5`, `C6`, `C7` |
| privilege-escalation | 4 | `E1`, `E2`, `E3`, `E8` |
| lateral-movement | 5 | `L1`, `L2`, `L5`, `L6`, `L7` |
| defense-evasion | 4 | `DE1`, `DE2`, `DE3`, `DE4` |
| persistence | 3 | `P1`, `P2`, `P3` |
| execution | 2 | `EX1`, `EX2` |
| defense-validation | 6 | `V1`, `V2`, `V3`, `S5`, `S6`, `S7` |

<!-- END:phases -->

## Further resources

- [Overview](https://dynatrace-oss.github.io/kimera/overview/) and the [technique model](https://dynatrace-oss.github.io/kimera/concepts/technique-model/)
- Guides: [admission controls](https://dynatrace-oss.github.io/kimera/guides/admission-controls/), [network segmentation](https://dynatrace-oss.github.io/kimera/guides/network-segmentation/), [CI with the Helm Job](https://dynatrace-oss.github.io/kimera/guides/ci-helm-job/), [Dynatrace enrichment](https://dynatrace-oss.github.io/kimera/guides/dynatrace-enrichment/) and [writing a technique](https://dynatrace-oss.github.io/kimera/guides/write-a-technique/)
- Reference: [MCP tools](https://dynatrace-oss.github.io/kimera/reference/mcp-tools/), [CLI](https://dynatrace-oss.github.io/kimera/reference/cli/), [configuration](https://dynatrace-oss.github.io/kimera/reference/configuration/), [Helm values](https://dynatrace-oss.github.io/kimera/reference/helm/) and [architecture](https://dynatrace-oss.github.io/kimera/reference/architecture/)
- [Troubleshooting](https://dynatrace-oss.github.io/kimera/troubleshooting/)
- External: [MITRE ATT&CK for Containers](https://attack.mitre.org/matrices/enterprise/containers/), [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes), [Microsoft Threat Matrix for Kubernetes](https://microsoft.github.io/Threat-Matrix-for-Kubernetes/) and the [Model Context Protocol](https://modelcontextprotocol.io/)

## Contributing

[`CONTRIBUTING.md`](https://github.com/dynatrace-oss/kimera/blob/main/CONTRIBUTING.md) and the [contribution guide](https://dynatrace-oss.github.io/kimera/contribution-guide/) cover setup and the test, lint and type gates. A security issue in Kimera itself goes to [GitHub Security Advisories](https://github.com/dynatrace-oss/kimera/security/advisories), not a public issue.

## License

Apache License 2.0. See [LICENSE](https://github.com/dynatrace-oss/kimera/blob/main/LICENSE) and [NOTICE](https://github.com/dynatrace-oss/kimera/blob/main/NOTICE).

Kubernetes, CNCF project names and Dynatrace are trademarks of their respective owners, used for identification only. No endorsement is implied. [`SOURCES.md`](https://github.com/dynatrace-oss/kimera/blob/main/docs/src/assets/logos/SOURCES.md) records the source and terms of each logo.
