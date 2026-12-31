# Kimera

K8s misconfiguration exploitation toolkit

<p align="center">
  <a href="https://dynatrace-oss.github.io/kimera/"><img src="https://raw.githubusercontent.com/dynatrace-oss/kimera/main/docs/src/assets/brand/kimera_logo.png" alt="Kimera" width="360"></a>
</p>

[![PyPI](https://img.shields.io/pypi/v/kimera.svg)](https://pypi.org/project/kimera/) [![CI](https://github.com/dynatrace-oss/kimera/actions/workflows/ci.yml/badge.svg)](https://github.com/dynatrace-oss/kimera/actions/workflows/ci.yml) [![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](https://github.com/dynatrace-oss/kimera/blob/main/LICENSE) [![Docs](https://img.shields.io/badge/docs-dynatrace--oss.github.io-blue)](https://dynatrace-oss.github.io/kimera/)

> **Authorized use only.** Kimera executes real attack techniques against live clusters. Kimera is for use only on clusters the operator owns or has explicit written permission to test, never on production, public or third-party infrastructure without that authorization. Users assume all liability. [Authorized use](https://dynatrace-oss.github.io/kimera/explanation/authorized-use/) lists the entry points that change a cluster.

## What it does

Kimera assesses Kubernetes workload configuration. It exposes 40 ATT&CK-mapped validation techniques through the `kimera` CLI and MCP. It tests admission, NetworkPolicy and RBAC controls and generates NetworkPolicy remediation for operator review. It reports success, dry-run state, evidence and operations not attempted as separate outcomes.

- CIS workload assessment and attack-surface enumeration
- Technique execution over CLI and MCP, with MCP dry run by default
- Defense validation with explicit pass, fail, error and skipped verdicts
- Dynatrace enrichment and provider-native queries in the published package

Kimera does not prove that a missing finding means safety, that `BLOCKED` means a control worked, or that provider evidence proves exploitability. A delete or rollback request alone is not cleanup evidence; the object state must be verified.

[![Kimera architecture](https://raw.githubusercontent.com/dynatrace-oss/kimera/main/docs/src/assets/diagrams/architecture-thumbnail.png)](https://dynatrace-oss.github.io/kimera/explanation/architecture/)

## Capability status

| Capability | Status | Current execution surface |
|---|---|---|
| Python CLI, MCP server, technique engine, assessment and validators | Shipped | PyPI `kimera` 0.4.6 |
| LLM remediation and Dynatrace enrichment/query | Shipped | Optional Python extras |
| Environment guard, evidence graph and newer provider readers | Experimental | Unreleased integration source tree only |
| Validation, remediation and evidence CRDs, Go operator, approval issuer library and runner Jobs | Experimental | Unreleased; the run reconciler runs in the kind harness |
| Approval service, typed execution registry and probe SDK | Planned | No execution surface |

## Compatibility

| Artifact | Verified state |
|---|---|
| Python package | PyPI 0.4.6 checked on 2026-12-23; CI tests Python 3.11, 3.12 and 3.13 |
| Integration tree | `pyproject.toml` reports 0.4.5 plus unreleased changes |
| Python client to Kubernetes | No measured Kubernetes version floor or matrix is published |
| Experimental lifecycle API | Kubernetes 1.30 floor; envtested on 1.30.3 and 1.35.0 |
| Container and Helm chart | Experimental; no verified published image, and chart `appVersion` 3.0.0 does not match the Python package |

## Install

The supported local install is an isolated Python tool environment:

```bash
uv tool install 'kimera[all]'
```

`pipx install 'kimera[all]'` is equivalent. Python 3.11 or later is required. Source installs, extras, container limits and Helm constraints are in [Installation](https://dynatrace-oss.github.io/kimera/how-to/install/).

## Quickstart

The two commands below install the checked published release and print its version. The second command's output is literal.

<!--quick-start-begin-->

```bash
uv tool install 'kimera[all]==0.4.6'
kimera --version
```

```text
kimera, version 0.4.6
```

<!--quick-start-end-->

The read-only cluster path continues in [Getting started](https://dynatrace-oss.github.io/kimera/tutorials/getting-started/). MCP client setup is in [Connect an agent](https://dynatrace-oss.github.io/kimera/tutorials/connect-an-agent/).

## Authorized lab example

This example is illustrative and only for a disposable authorized lab. It assumes cluster `kind-kimera-test`, namespace `kimera-lab` and Deployment `demo`.

| Boundary | Value |
|---|---|
| Approval | Written operator authorization outside the published tool |
| Operation budget | One Deployment patch and one matching recovery operation |
| Expected resources | No new Deployment; the existing first container is patched |
| Rollback | `kimera -n kimera-lab revert` |
| Cleanup verification | Privileged fields and `hostPID` are absent or restored after rollback |

```bash
kimera --dry-run -n kimera-lab exploit privileged-containers --service demo --mode vulnerable
kimera -n kimera-lab exploit privileged-containers --service demo --mode vulnerable
kimera -n kimera-lab revert
```

The published package does not enforce the approval or operation budget. The full procedure, cleanup verification and experimental signed-approval boundary are in [Authorized lab validation](https://dynatrace-oss.github.io/kimera/how-to/authorized-lab-validation/).

## Extend

[Write a technique](https://dynatrace-oss.github.io/kimera/how-to/write-a-technique/) covers the YAML schema, registry entry, authorization boundary, live-test procedure and catalog regeneration check.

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

## Documentation

- [Tutorials](https://dynatrace-oss.github.io/kimera/tutorials/getting-started/) for new users following a guided first path
- [How-to guides](https://dynatrace-oss.github.io/kimera/how-to/use-cases/) for operators completing a specific validation or operations task
- [Reference](https://dynatrace-oss.github.io/kimera/reference/) for users and integrators looking up exact commands, tools, schemas and terms
- [Explanation](https://dynatrace-oss.github.io/kimera/explanation/concepts/) for reviewers and contributors interpreting architecture, threat and safety boundaries

## Resources

- [Architecture](https://dynatrace-oss.github.io/kimera/explanation/architecture/) separates shipped, experimental and planned components
- [Threat model](https://dynatrace-oss.github.io/kimera/explanation/threat-model/) states actors, controls and residual risks
- [Validation recipe library](https://dynatrace-oss.github.io/kimera/reference/recipe-library/) distinguishes executable techniques from offline contracts and API-only objects
- [Provider integrations](https://dynatrace-oss.github.io/kimera/reference/provider-integrations/) states provider status, credentials and evidence boundaries
- [Lifecycle API](https://dynatrace-oss.github.io/kimera/reference/lifecycle-api/) links the generated CRD field reference
- [Examples](https://dynatrace-oss.github.io/kimera/reference/examples/) labels runnable, illustrative, API-only and invalid example states
- [Glossary](https://dynatrace-oss.github.io/kimera/reference/glossary/) and [external resources](https://dynatrace-oss.github.io/kimera/reference/resources/) define terms and official references

## Contributing

[`CONTRIBUTING.md`](https://github.com/dynatrace-oss/kimera/blob/main/CONTRIBUTING.md), the [contribution guide](https://dynatrace-oss.github.io/kimera/how-to/contribution-guide/) and the [code of conduct](https://github.com/dynatrace-oss/kimera/blob/main/CODE_OF_CONDUCT.md) cover setup, review and participation. The current contributing guide documents no DCO sign-off requirement.

## Security

Vulnerability reports go privately through [`SECURITY.md`](https://github.com/dynatrace-oss/kimera/blob/main/SECURITY.md), not to a public issue. The [safety model](https://dynatrace-oss.github.io/kimera/explanation/safety-model/) and [threat model](https://dynatrace-oss.github.io/kimera/explanation/threat-model/) state the MCP authentication, parameter-substitution, RBAC and cleanup limits.

## License

Apache License 2.0, copyright Dynatrace LLC. [LICENSE](https://github.com/dynatrace-oss/kimera/blob/main/LICENSE) and [NOTICE](https://github.com/dynatrace-oss/kimera/blob/main/NOTICE) carry the license text and attribution notices.
