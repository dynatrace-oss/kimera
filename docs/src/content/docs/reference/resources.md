---
title: Resources
description: Official external documentation and security references used by Kimera documentation.
audience: Users and contributors who need authoritative external references rather than Kimera's summaries
prerequisites:
  - Network access to open external links
risk: None; this page links to external documentation and performs no operation
expected_result: The reader reaches official Kubernetes, provider and security references
cleanup: No cleanup applies
---

Kimera documentation summarizes only the behavior implemented in this repository. These external references are the authoritative sources for the platforms and data formats Kimera uses.

## Kubernetes and deployment

- [Kubernetes documentation](https://kubernetes.io/docs/home/)
- [Kubernetes API dry-run authorization](https://kubernetes.io/docs/reference/using-api/api-concepts/#dry-run-authorization)
- [Kubernetes NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [Kubernetes Pod Security Admission](https://kubernetes.io/docs/concepts/security/pod-security-admission/)
- [kind](https://kind.sigs.k8s.io/)
- [Helm](https://helm.sh/docs/)

## Agent and application protocols

- [Model Context Protocol](https://modelcontextprotocol.io/)
- [MCP lifecycle specification, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/lifecycle)

## Kubernetes threat and baseline references

- [MITRE ATT&CK for Containers](https://attack.mitre.org/matrices/enterprise/containers/)
- [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes)
- [Microsoft Threat Matrix for Kubernetes](https://microsoft.github.io/Threat-Matrix-for-Kubernetes/)

## Provider and evidence sources

- [Dynatrace documentation](https://docs.dynatrace.com/)
- [Trivy documentation](https://trivy.dev/docs/)
- [Tetragon documentation](https://tetragon.io/docs/)
- [Kubescape documentation](https://kubescape.io/docs/)
- [Falco documentation](https://falco.org/docs/)
- [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [FIRST EPSS](https://www.first.org/epss/)

## Project governance

- [Kimera security policy](https://github.com/dynatrace-oss/kimera/blob/main/SECURITY.md)
- [Kimera contributing guide](https://github.com/dynatrace-oss/kimera/blob/main/CONTRIBUTING.md)
- [Kimera code of conduct](https://github.com/dynatrace-oss/kimera/blob/main/CODE_OF_CONDUCT.md)
- [Kimera license](https://github.com/dynatrace-oss/kimera/blob/main/LICENSE)

The GitHub policy links target files that exist on the public main branch. Integration-only deep dives are exposed as generated static copies inside this site rather than through `blob/main` links.
