---
title: Defense validation
description: "How validate_defense and kimera validate-control test admission, network policy and RBAC, and how untested checks are reported."
audience: "Operators and reviewers interpreting defense-validation verdicts"
prerequisites:
  - "Authorized use"
risk: "None for this page; network-policy validation creates a short-lived probe pod when run"
expected_result: "The reader can distinguish pass, fail, error and skipped verdicts and know what each method writes"
cleanup: "No cleanup applies to this page; validator procedures clean up their probe pod"
---

Defense validation tests whether admission control, network policy and RBAC hold in one namespace. Admission and RBAC checks write nothing that persists. Network-policy checks create one probe pod and normally delete it before returning.

:::caution
`kimera validate-control` creates a pod in the target namespace. It runs only against clusters covered by the [authorized-use rules](/kimera/explanation/authorized-use/).
:::

## Entry points

The MCP tool is `validate_defense(namespace, control_type)`. The CLI command is `kimera validate-control --type <type>`; `--json` prints one JSON object per control report interleaved with operational log lines, not one machine-clean document. Both default to `all` and dispatch to the same validators.
<!-- source: src/kimera/mcp/server.py:261-295 -->
<!-- source: src/kimera/cli/validate.py:20-60 -->
<!-- source: src/kimera/container/validation/engine.py:61-84 -->

| Control type | Method | Cluster writes |
|---|---|---|
| `admission` | Submits test pods with server-side dry run | None persisted |
| `network-policy` | Static policy analysis, then TCP probes from a probe pod | One pod, normally deleted afterwards |
| `rbac` | Reads service accounts, bindings and the rules of bound roles | None |
<!-- source: src/kimera/container/validation/admission.py:290-306 -->
<!-- source: src/kimera/container/validation/network_policy.py:72-184 -->
<!-- source: src/kimera/container/validation/rbac.py:130-195,268-279 -->

## Admission

Each test case is a pod spec submitted with `dry_run="All"`. A 403 or 422 response counts as a rejection. The implementation does not distinguish a policy rejection from a caller-RBAC denial at either status, so a PASS can be an authorization artifact rather than proof of the admission policy. An admitted pod that should have been rejected is a `FAIL`.
<!-- source: src/kimera/container/validation/admission.py:290-362 -->

## Network policy

Static checks run first: whether a default-deny policy exists, and whether flows the policy set declares are severed. The CLI passes the profile's [`network_topology`](/kimera/explanation/remediation-scope/), so declared external egress is checked too.
<!-- source: src/kimera/container/validation/network_policy.py:72-84 -->
<!-- source: src/kimera/container/validation/netpol_checks.py:120-205 -->
<!-- source: src/kimera/cli/validate.py:54-60 -->

The published and unguarded paths deploy the fixed-name `kimera-netpol-probe` pod and test TCP reachability from it to blocked targets and to in-namespace services. A pre-existing pod with that name is deleted and replaced, so the fixed name is part of the authorization scope. The experimental guarded path instead adds a run-unique suffix. The probe carries only Kimera labels, so it measures what an unlabeled pod can reach. The [safety model](/kimera/explanation/safety-model/) describes its deadline and cleanup.
<!-- source: src/kimera/container/validation/network_policy.py:95-180 -->
<!-- source: src/kimera/container/validation/netpol_probe.py:29-32,45-73 -->

The probe container sets `runAsNonRoot: false` and runs as the image's default user. A namespace enforcing the Pod Security Admission `restricted` level rejects it, and the active tests are then reported as `ERROR`.
<!-- source: src/kimera/container/validation/netpol_probe.py:63-66,87-94 -->

## RBAC

For each service account, the validator lists the RoleBindings and ClusterRoleBindings that name it and reads the bound roles. It reports a `cluster-admin` binding, wildcard rules and listed dangerous permissions as `FAIL`.
<!-- source: src/kimera/container/validation/rbac.py:221-310 -->

The RBAC module docstring says it uses `SelfSubjectAccessReview`. The code does not: it reads bindings and role rules. A role it cannot read is skipped, and a failed binding list is ignored. Neither produces an `ERROR`, so an RBAC report can under-count without saying so.
<!-- source: src/kimera/container/validation/rbac.py:17-19,205-207 (docstrings) vs 264-267 (code comment) -->
<!-- source: src/kimera/container/validation/rbac.py:172-173,193-194,278-279 -->

## ERROR instead of PASS

A check that Kimera could not run is reported as `ERROR`, never `PASS`.
<!-- source: src/kimera/container/validation/models.py:27-33 -->

- A probe pod that cannot be deployed adds one `active-connectivity-tests` result with `NOT_EXECUTED`.
  <!-- source: src/kimera/container/validation/network_policy.py:98-127 -->
- A probe with no usable network tool reports `UNKNOWN`, recorded as `ERROR`.
  <!-- source: src/kimera/container/validation/netpol_targets.py:69-80 -->
- A declared flow that the policy set severs is an `ERROR` under `policy-reachability` or `external-egress-reachability`.
  <!-- source: src/kimera/container/validation/netpol_checks.py:147-205 -->
- An admission response other than 403 or 422, or any other exception, is an `ERROR`.
  <!-- source: src/kimera/container/validation/admission.py:363-386 -->

Each report carries `passed`, `failed`, `errors` and `all_passed`. `all_passed` is true only with no failures and no errors.
<!-- source: src/kimera/container/validation/models.py:77-111 -->

The aggregate fields do not all count errors:

- The MCP tool sets `all_secure` from failures alone, and its summary says "defenses are holding" when nothing failed. Errors are visible only in each report's `errors` field.
  <!-- source: src/kimera/mcp/server.py:301-313 -->
- The MCP tool does not pass `network_topology`, so declared external egress is not checked through MCP.
  <!-- source: src/kimera/mcp/server.py:290-295 -->
- The CLI totals row shows `SECURE` only with zero failures and zero errors. The log line after it reports success when nothing failed, even with errors.
  <!-- source: src/kimera/container/validation/engine.py:171-191 -->
- `kimera validate-control` exits 0 whatever the verdicts.
  <!-- source: src/kimera/cli/validate.py:54-60 (return value discarded) -->

## Defense-tool version detection

`S5`, `S6` and `S7` are API-mode techniques run through `attempt_technique`. They are not part of `validate_defense`. Each lists DaemonSets or Deployments in the tool's namespace, matches a name prefix, parses the image tag, and compares numeric version components with the boundary recorded in the technique YAML. No exploit is attempted.
<!-- source: src/kimera/core/api_executor_reads.py:31-92 -->
<!-- source: src/kimera/config/techniques/S5-cilium-startup-window.yaml:33-45 -->

| ID | Tool | Looks in | Version boundary recorded in the YAML | CVE recorded in the YAML |
|---|---|---|---|---|
| `S5` | Cilium | `kube-system` DaemonSet | 1.13.1 | CVE-2023-27595 |
| `S6` | OPA Gatekeeper | `gatekeeper-system` Deployment | 3.6.0 | CVE-2021-43979 |
| `S7` | Kyverno | `kyverno` Deployment | 1.13.0 | CVE-2024-48921 |
<!-- source: src/kimera/config/techniques/S5-cilium-startup-window.yaml:38-44 -->
<!-- source: src/kimera/config/techniques/S6-gatekeeper-sync-race.yaml:39-45 -->
<!-- source: src/kimera/config/techniques/S7-kyverno-ssrf.yaml:47-53 -->

`success` is true when the tool is found, whatever its version. The version verdict is in `evidence`: `TOOL_VULNERABLE`, `TOOL_PATCHED` or `VERSION_UNKNOWN`. An image tag that is not a version, such as a digest, yields `VERSION_UNKNOWN`. A forbidden list yields `ACCESS_DENIED`, and an absent tool yields `TOOL_NOT_FOUND`. Both summarise as `BLOCKED`, as the [outcomes page](/kimera/explanation/outcomes/) explains.
<!-- source: src/kimera/core/api_executor_reads.py:60-92 -->

The recorded boundary is configuration data, not independent proof of a vendor fix. `S6` is the material case: [CVE-2021-43979](https://nvd.nist.gov/vuln/detail/CVE-2021-43979) is disputed by the vendor and its description covers Gatekeeper through 3.7.0, while the YAML records 3.6.0 as the boundary. An `S6` `TOOL_PATCHED` marker is therefore not evidence that the race is mitigated. The technique text separately names a ValidatingAdmissionPolicy exemption-matching issue as open as of Gatekeeper 3.17. For `S7`, the recorded CVE boundary covers only the PolicyException namespace bypass; it does not cover the separate CEL SSRF class described in the technique YAML.
