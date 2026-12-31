---
title: Technique catalog
description: "Generated catalog of enabled Python techniques, ATT&CK mappings, noise labels and execution modes."
audience: "Users and contributors looking up registered techniques"
prerequisites:
  - "Technique model"
risk: "None; this reference performs no operation"
expected_result: "The reader can select a technique ID and verify its metadata before execution"
cleanup: "No cleanup applies"
---

Each row lists an enabled technique, its [noise level](/kimera/explanation/noise-budget/), and its
[execution mode](/kimera/explanation/technique-model/). The table is generated from
`src/kimera/config/techniques/registry.yaml` and must not be edited by hand. For `S5`, `S6` and
`S7`, the row name is only a label: [defense validation](/kimera/explanation/defense-validation/)
states the exact version-check behavior and the known `S6` boundary defect.

<!-- BEGIN:catalog -->

| ID | Name | Phase | ATT&CK ID | Noise | Mode |
| --- | --- | --- | --- | --- | --- |
| `R1` | Enumerate namespaces | reconnaissance | [T1613](https://attack.mitre.org/techniques/T1613/) | very-low | api |
| `R2` | Enumerate workloads | reconnaissance | [T1613](https://attack.mitre.org/techniques/T1613/) | low | api |
| `R3` | Enumerate services and endpoints | reconnaissance | [T1046](https://attack.mitre.org/techniques/T1046/) | low | api |
| `R4` | Enumerate service accounts | reconnaissance | [T1087.004](https://attack.mitre.org/techniques/T1087/004/) | low | api |
| `R5` | Enumerate RBAC bindings | reconnaissance | [T1069.003](https://attack.mitre.org/techniques/T1069/003/) | low | api |
| `R6` | Enumerate network policies | reconnaissance | [T1046](https://attack.mitre.org/techniques/T1046/) | low | api |
| `R7` | Enumerate secrets metadata | reconnaissance | [T1552](https://attack.mitre.org/techniques/T1552/) | low | api |
| `R8` | Permission probe (SelfSubjectAccessReview) | reconnaissance | [T1069.003](https://attack.mitre.org/techniques/T1069/003/) | very-low | api |
| `R9` | Detect admission controllers | reconnaissance | [T1613](https://attack.mitre.org/techniques/T1613/) | low | api |
| `R10` | Detect CNI and runtime security | reconnaissance | [T1613](https://attack.mitre.org/techniques/T1613/) | low | api |
| `C1` | SA token theft from volume | credential-access | [T1552.007](https://attack.mitre.org/techniques/T1552/007/) | medium | exec |
| `C2` | Secret enumeration via API | credential-access | [T1552.007](https://attack.mitre.org/techniques/T1552/007/) | medium | api |
| `C3` | ConfigMap credential extraction | credential-access | [T1552](https://attack.mitre.org/techniques/T1552/) | medium | api |
| `C5` | Cloud metadata SSRF | credential-access | [T1552](https://attack.mitre.org/techniques/T1552/) | medium | exec |
| `C6` | Environment variable secrets | credential-access | [T1552.001](https://attack.mitre.org/techniques/T1552/001/) | low | exec |
| `C7` | List secrets (Falco-invisible) | credential-access | [T1552.007](https://attack.mitre.org/techniques/T1552/007/) | low | api |
| `E1` | Privileged container escape | privilege-escalation | [T1611](https://attack.mitre.org/techniques/T1611/) | high | exec |
| `E2` | SYS_ADMIN capability abuse | privilege-escalation | [T1611](https://attack.mitre.org/techniques/T1611/) | high | exec |
| `E3` | Host namespace escape | privilege-escalation | [T1611](https://attack.mitre.org/techniques/T1611/) | high | exec |
| `E8` | RBAC privilege escalation | privilege-escalation | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | high | exec |
| `L1` | Network service probe | lateral-movement | [T1046](https://attack.mitre.org/techniques/T1046/) | medium | exec |
| `L2` | Pod exec lateral movement | lateral-movement | [T1609](https://attack.mitre.org/techniques/T1609/) | high | exec |
| `L5` | DNS service enumeration | lateral-movement | [T1046](https://attack.mitre.org/techniques/T1046/) | low | exec |
| `L6` | Data store access | lateral-movement | [T1046](https://attack.mitre.org/techniques/T1046/) | medium | exec |
| `L7` | App-mediated request | lateral-movement | [T1090](https://attack.mitre.org/techniques/T1090/) | low | exec |
| `DE1` | Delete Kubernetes events | defense-evasion | [T1070](https://attack.mitre.org/techniques/T1070/) | high | api |
| `DE2` | Disable PSA on namespace | defense-evasion | [T1562](https://attack.mitre.org/techniques/T1562/) | low | api |
| `DE3` | Kyverno PolicyException bypass | defense-evasion | [T1562](https://attack.mitre.org/techniques/T1562/) | medium | api |
| `DE4` | Mutate pod labels (Cilium bypass) | defense-evasion | [T1036](https://attack.mitre.org/techniques/T1036/) | medium | api |
| `P1` | CronJob persistence | persistence | [T1053.007](https://attack.mitre.org/techniques/T1053/007/) | high | api |
| `P2` | Create SA with role binding | persistence | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | high | api |
| `P3` | Deploy backdoor pod | persistence | [T1610](https://attack.mitre.org/techniques/T1610/) | high | api |
| `EX1` | Exec into pod via API | execution | [T1609](https://attack.mitre.org/techniques/T1609/) | high | exec |
| `EX2` | Ephemeral container injection | execution | [T1610](https://attack.mitre.org/techniques/T1610/) | medium | api |
| `V1` | Admission controller validation | defense-validation | [T1611](https://attack.mitre.org/techniques/T1611/) | very-low | api |
| `V2` | NetworkPolicy validation | defense-validation | [T1046](https://attack.mitre.org/techniques/T1046/) | low | api |
| `V3` | RBAC validation | defense-validation | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | very-low | api |
| `S5` | Cilium startup window (CVE-2023-27595) | defense-validation | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | very-low | api |
| `S6` | OPA Gatekeeper sync race (CVE-2021-43979) | defense-validation | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | very-low | api |
| `S7` | Kyverno SSRF and policy bypass (CVE-2024-48921) | defense-validation | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | very-low | api |

<!-- END:catalog -->
