---
title: Remediation scope
description: "How generated NetworkPolicy remediation is targeted, corrected and applied, including topology and cleanup boundaries."
audience: "Operators and reviewers evaluating generated remediation before application"
prerequisites:
  - "Authorized use and Kubernetes NetworkPolicy selectors"
risk: "None for this page; applying generated remediation is high risk and covered by Remediation"
expected_result: "The reader can choose targeted or namespace scope and predict what deterministic correction preserves"
cleanup: "No cleanup applies to this page; applied remediation cleanup is covered by Operations"
---

For `missing-network-policies` and `all`, `kimera generate` requests NetworkPolicy remediation either for the one workload an exploit ran from or for the whole namespace. Targeted scope constrains only the source workload and drops non-NetworkPolicy documents. Namespace scope asks the model for a namespace-wide set with a default-deny policy and keeps every syntactically valid resource document the model emits; no deterministic check proves that the emitted set selects every pod. Other remediation types can emit hardened Deployment YAML; the applier supports NetworkPolicy only, so `--apply` skips those documents.

:::caution
`kimera exploit`, `kimera apply` and `generate --apply` change the cluster. They run only against clusters covered by the [authorized-use rules](/kimera/explanation/authorized-use/).
:::

## Choosing the scope

```bash illustrative
kimera -n unguard exploit missing-network-policies --json > findings.json
kimera -n unguard generate --from-findings findings.json          # targeted scope
```

`--scope` takes `targeted` or `namespace`. It defaults to `targeted` when `--from-findings` is given and to `namespace` otherwise. `--scope targeted` without findings exits non-zero.
<!-- source: src/kimera/cli/generate.py:79-91,200-213 -->
<!-- source: src/kimera/cli/generate.py:115-118 (ValueError raised as ClickException) -->

The findings must come from the namespace given with `-n`, and their source workload must still exist there. Otherwise generation stops.
<!-- source: src/kimera/container/remediations/targeted.py:73-85 -->

`--scope` applies to remediation only. `--mode exploit` ignores it.
<!-- source: src/kimera/cli/generate.py:147-163 -->

## DENY, KEEP and REVIEW

With findings, every observed path from the source workload is classified and printed before the set is written. The first rule that matches decides.
<!-- source: src/kimera/container/remediations/generator.py:148-151 -->
<!-- source: src/kimera/container/remediations/finding_scope.py:79-115 -->

1. A path whose result is unknown is listed as not measured and left unclassified.
2. Port 53 is KEEP, because every targeted set permits DNS.
3. A destination whose workload name, or whose first DNS segment, is declared as an in-namespace dependency of the source in `network_topology` is KEEP. The first-segment rule can therefore match a dotted cross-namespace name with the same leading segment.
4. An undeclared data-store port (3306, 5432, 6379, 27017) is DENY.
5. A destination outside the namespace is DENY.
6. Any other in-namespace destination is REVIEW. It is denied and listed for a decision; declaring it and regenerating keeps it.
<!-- source: src/kimera/container/remediations/finding_scope.py:93-113,136-139 -->
<!-- source: src/kimera/container/make_vulnerable/missing_network_policies.py:30-35 (DATA_STORE_PORTS) -->

A source's declared dependencies are the workloads whose `allowed_ingress_from` selectors match the source's labels. `allowed_egress_to` declarations do not affect the DENY, KEEP or REVIEW printout, although the final targeted egress includes them.
<!-- source: src/kimera/container/remediations/finding_scope.py:60-76 -->

## Targeted enforcement

The model's output is reduced to what the finding justifies, and every change is logged as a warning:
<!-- source: src/kimera/container/remediations/targeted.py:101-138 -->

- Documents that are not NetworkPolicies are dropped.
- A policy with no `matchLabels`, which would select every pod, is dropped. Targeted scope emits no default-deny.
- A policy selecting another workload is dropped.
- If no policy selects the source, one is built.
  <!-- source: src/kimera/container/remediations/targeted.py:141-152,119-121 -->

The egress of the first remaining policy is then replaced with DNS, the declared dependencies on their resolved target ports, and the declared external destinations. Nothing else is permitted. When no service `targetPort` or container port resolves for a dependency, its rule carries no `ports` restriction and therefore permits all ports to that destination.
<!-- source: src/kimera/container/remediations/targeted.py:123-128,193-200 -->

Only that first policy is rewritten. If the model emits a second policy selecting the source, its egress rules stay as written, and NetworkPolicy egress rules add up. Ingress rules stay as the model wrote them.
<!-- source: src/kimera/container/remediations/targeted.py:123-127 (only kept[0] is modified) -->

## Namespace scope

Namespace scope keeps the full set the model writes. For `missing-network-policies` and `all`, a deterministic pass adds egress rules for declared flows the set denies and for declared external destinations when it can identify the governing policy or create a workload-scoped external-egress policy.
<!-- source: src/kimera/container/remediations/generator.py:172-176,204-240 -->

## Network topology

`network_topology` in a profile drives generation. The map key names the workload an entry applies to.
<!-- source: src/kimera/application/config/schemas.py:218-237 -->

```yaml illustrative
network_topology:
  unguard-mariadb:
    allowed_ingress_from:                      # omit the key to leave ingress undeclared;
      - {app.kubernetes.io/name: like-service} # an empty list means block all ingress
  unguard-user-simulator:
    allowed_egress_to:                         # destinations outside the namespace
      - cidr: 0.0.0.0/0
        except: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.169.254/32]
        ports: [80, 443]
        protocol: TCP
```

- `allowed_ingress_from` is a list of pod label selectors. An omitted key leaves ingress undeclared. An empty list blocks all ingress.
  <!-- source: src/kimera/application/config/schemas.py:225-233 -->
- `allowed_egress_to` lists destinations outside the namespace. Each has a `cidr`, an optional `except` list, at least one port in 1 to 65535, and `protocol` `TCP` or `UDP` (default `TCP`).
  <!-- source: src/kimera/application/config/schemas.py:187-215,234-236 -->

A workload with an external dependency needs `allowed_egress_to`, or a default-deny set severs it. The workload can then fail to start while every app-to-app flow still passes, which can be mistaken for a segmentation failure. Nothing is inferred: an undeclared destination is not permitted.
<!-- source: src/kimera/container/validation/netpol_checks.py:194-200 (remediation hint) -->
<!-- source: src/kimera/container/remediations/targeted.py:194 ("Nothing else") -->

`kimera validate-control --type network-policy` reports a declared flow that the applied set severs as `ERROR`. The [defense validation page](/kimera/explanation/defense-validation/) lists the checks.
<!-- source: src/kimera/container/validation/netpol_checks.py:147-205 -->

## Applying the result

`generate` writes `kimera-remediations.yaml` by default and applies nothing. `--apply` applies the file after a confirmation prompt, which `--yes` or `--dry-run` skips. `kimera apply <file>` applies an existing file.
<!-- source: src/kimera/cli/generate.py:120-121,178-197 -->
<!-- source: src/kimera/cli/manage.py:150-160 -->

The applier creates NetworkPolicies only and skips other kinds. It adds the label `app.kubernetes.io/managed-by: kimera` and fills in the namespace when it is missing. A non-dry-run unguarded apply records the operation in the legacy journal; guarded experimental execution uses its own operation records.
<!-- source: src/kimera/container/resource_applier.py:23-27,115-150,211-219 -->
<!-- source: src/kimera/cli/manage.py:159-160; src/kimera/cli/generate.py:196-197 -->

When reverting a recorded apply operation, `kimera revert` removes applied policies by that label. It deletes every Kimera-labelled NetworkPolicy in the namespace, including policies from earlier runs. The [safety model](/kimera/explanation/safety-model/) describes the journal.
<!-- source: src/kimera/cli/manage.py:164-190 -->
