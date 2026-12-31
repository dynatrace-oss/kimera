---
title: Network segmentation
description: "Declare network topology, validate isolation and generate scoped NetworkPolicy remediation."
audience: "Operators validating or remediating network segmentation in an authorized namespace"
prerequisites:
  - "Kimera installed"
  - "Authorization for the target cluster and namespace"
  - "A profile containing accurate network_topology declarations"
risk: "High; validation creates a probe pod and the exploit or remediation path mutates NetworkPolicy or workload reachability"
expected_result: "Topology is declared, isolation checks report evidence and generated policies preserve declared dependencies"
cleanup: "Delete the probe pod if a failed run leaves one, then revert generated or exploit-created resources through Operations"
---

A profile's `network_topology` block drives NetworkPolicy generation and validation. Each map key names the workload the entry applies to.

| Field | Required value for the validation example |
|---|---|
| Target scope | One authorized namespace substituted for `target-namespace` |
| Approval | Written operator authorization for probe creation, the optional exploit run and NetworkPolicy creation |
| Operation budget | One short-lived probe pod for validation; any exploit or remediation run separately counts only the objects named by its own procedure |
| Expected resources | A deleted probe pod for validation, plus reviewed NetworkPolicy objects only if remediation is applied |
| Rollback | `kimera -n target-namespace revert` after ownership inspection |
| Cleanup verification | Probe pod absent, no unintended Kimera-labelled NetworkPolicy remains and declared topology still passes |

The published package does not enforce the approval or budget. They are operator controls outside the tool.

:::caution
`kimera validate-control` creates a probe pod and `kimera exploit` changes cluster state. Run them only against a cluster you own or are authorized to test. See [authorized use](/kimera/explanation/authorized-use/).
:::

## Declaring topology

An entry declares who may reach a workload and where it may reach out:

```yaml illustrative
network_topology:
  unguard-mariadb:
    allowed_ingress_from:                        # omit to leave ingress undeclared;
      - {app.kubernetes.io/name: like-service}   # an empty list blocks all ingress
  unguard-proxy-service:
    allowed_egress_to:                           # destinations outside the namespace
      - cidr: 0.0.0.0/0
        except: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.169.254/32]
        ports: [80, 443]
        protocol: TCP
```

`allowed_ingress_from` lists the pod label selectors permitted to send ingress. `allowed_egress_to` lists external destinations by CIDR, with `except` ranges carved out, plus `ports` and `protocol`. Nothing is inferred into the declarations. In targeted remediation the replacement egress permits no undeclared destination; in namespace remediation the topology guides the model and deterministic gap closure but does not remove undeclared permissions the model writes. A workload with an external dependency needs `allowed_egress_to`, or a default-deny set severs it while every in-namespace flow still passes.

## Validating isolation

`kimera validate-control --type network-policy` deploys a short-lived probe pod and tests pod-to-pod connectivity against what the policies should allow. The CLI applies the profile's `network_topology`, so declared external egress is part of the check.

```bash illustrative
kimera -n target-namespace validate-control --type network-policy
```

## Generating scoped policies

A namespace-wide policy set constrains every pod. To scope a set to one exploited workload, feed its findings back:

```bash illustrative
kimera -n target-namespace exploit missing-network-policies --json > findings.json
kimera -n target-namespace generate --from-findings findings.json
```

Targeted scope emits policies for the findings' source workload only. The [remediation scope](/kimera/explanation/remediation-scope/) page describes how each observed path is classified and what the deterministic pass corrects.
