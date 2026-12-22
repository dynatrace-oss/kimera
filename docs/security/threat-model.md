# Kimera threat model

Kimera's Python interfaces can read Kubernetes data, call external services, and reach side effects under their configured credentials. The executable admission contract covers one read-only namespace assessment and the five mutation families in the mutation admission contract. This model describes the candidate source, the approved environment-guard contract, and the future Go-controller design as of 2026-12-22. It makes no claims about any deployed environment.

## Actors, assets, and trust boundaries

Callers include CLI users, automation and Model Context Protocol (MCP) clients. Operators set configuration, credentials and limits. Kubernetes authenticates the Kubernetes client identity independently of the caller. In guarded execution, the operator explicitly supplies an environment profile. MCP tool arguments carry no authority over that profile or its credentials. In the future design, authenticated approvers authorize plans and a separate Go controller verifies approval before permitting side effects.

Protected assets include credentials and signing keys, workload state and availability, approved scope, reports, evidence and recovery records. Guarded execution adds the environment profile, durable run lock, local journal, baseline state, and measurement results. The trust assumptions are intact installed code, packaged checks, and operator-controlled configuration and credentials. Caller arguments, workload contents, provider records, model responses and local input files carry data, not authority.

| Boundary | Data flow and trust change |
|---|---|
| 1. Caller ↔ Python | The [CLI](../../src/kimera/cli/__init__.py#L70-L130) accepts arguments and renders results. [MCP](../../src/kimera/mcp/server.py#L405-L411) accepts tool calls over stdio or Streamable HTTP. Its [server construction](../../src/kimera/mcp/server.py#L49-L69) does not configure MCP caller authentication. |
| 2. Python ↔ Kubernetes | Unguarded clients use in-cluster configuration or ambient kubeconfig. A guarded client uses only the credential mode, kubeconfig path, and context selected by the environment profile. Existing Python paths can [write to Kubernetes](../../src/kimera/container/core/k8s_client.py#L149-L154). API responses bring [workload context](../../src/kimera/container/remediations/cluster_context.py#L38-L62) into Python. Authentication of the API server does not make object contents trusted instructions. |
| 3. Python ↔ providers and models | The [query adapter](../../src/kimera/cli/query.py#L54-L90) returns provider records. [Generation](../../src/kimera/container/remediations/generator.py#L142-L176) sends cluster context and any enrichment to the model backend. Provider data and generated proposals remain untrusted. [Local YAML checks](../../src/kimera/container/remediations/output_validation.py#L20-L54) check shape and required fields. They do not establish Kubernetes validity, policy compliance or approval. |
| 4. Python ↔ stored artifacts | Generation can [read findings from a file](../../src/kimera/cli/generate.py#L200-L213) and [write generated YAML](../../src/kimera/cli/generate.py#L169-L197). Unguarded runs keep the [working-directory journal](../../src/kimera/container/core/journal.py#L25-L75). Guarded runs store journal and baseline state in the profile-selected owner-only state directory, keyed by verified cluster and namespace identity. [Legacy revert](../../src/kimera/cli/manage.py#L50-L79) can clear the legacy journal without verifying recovered state; guarded recovery is not complete until semantic verification passes and lock absence is confirmed. |
| 5. Caller and approver → Go → Kubernetes and evidence storage (future) | Python submits scoped requests through the Kubernetes API. The approver supplies a signed receipt. Go verifies the receipt and mediates effects under separate Kubernetes identities. The controller consumes evidence references, not provider credentials or raw model output as authority. |

## Assessment admission contract

The [shared policy](../../src/kimera/core/policy.py#L17-L66) makes a local decision without side effects. The request has exactly `operation`, `namespace` and `budget`. The operation must be `assess_namespace` and the namespace must be a Kubernetes DNS label. The budget must contain exactly `operations: 1` and `mutations: 0`, as strict integers. The policy denies missing or unknown fields, invalid types, unsupported operations and other budgets. It returns `allowed` and a stable `reason` without echoing caller input.

Each handler constructs the internal request using the effective namespace. The operation and budget are not caller options. Unknown-field rejection applies to the internal request and its budget, not to the existing Click or MCP envelopes. The candidate adds no MCP wire validation.

Both interfaces return the denial reason before constructing a Kubernetes client or reading workloads. The [CLI group](../../src/kimera/cli/__init__.py#L108-L122) checks the namespace from the resolved configuration. [`assess_target`](../../src/kimera/mcp/server.py#L114-L140) checks the namespace from the tool call. Its `kubeconfig` argument does not select credentials in the [MCP client factory](../../src/kimera/mcp/server.py#L72-L80).

A valid DNS label establishes syntax only. The decision neither authenticates the caller nor authorizes the target. Kubernetes RBAC still controls access for the Kubernetes client identity. The budget counts one namespace assessment and zero mutations. It does not bound rows, API calls, elapsed time or concurrency.

The [assessor](../../src/kimera/core/assessor.py#L226-L274) lists Deployments and NetworkPolicies in the effective namespace. CLI JSON and MCP retain `namespace`, `workloads_scanned`, `findings` and `summary` in the successful [report](../../src/kimera/core/findings.py#L54-L81). [CLI text](../../src/kimera/cli/assess.py#L31-L65) retains its findings table or no-findings message and scan count. The assessor logs a Deployment list API error and returns the initial report. An empty report therefore does not prove that the API read succeeded.

## Mutation admission contract

The same [shared policy](../../src/kimera/core/policy.py#L18-L100) admits five mutation operations: `mutate_deployment`, `mutate_network_policy`, `mutate_rbac`, `mutate_namespace`, and `run_probe_pod`. A mutation request carries exactly `operation`, `namespace`, and a `budget` of `operations: 1` and a positive `mutations` count. The policy denies unknown operations, unknown fields, invalid namespaces, and non-positive budgets, returning a stable `reason` without echoing caller input.

Every CLI and MCP path that reaches a Kubernetes write-verb calls the decision before its first mutating API call. The published [entry-point list](../../tests/policy/mutation_entry_points.json) enumerates those paths, and a [static drift test](../../tests/policy/test_mutation_entry_point_drift.py) fails when a new write-verb call site is unlisted. Execution-only effects (pod exec) are listed and classified but not gated; Wave 3 owns typed execution.

A denial aborts the whole command with zero cluster writes. A command spanning more than one family issues one decision per family and aborts before any write when any family is denied. The decision does not authenticate the caller or replace Kubernetes RBAC; it is a local admission gate, and the future Go controller remains the side-effect authority.

## Authorized environment guard contract

The approved environment guard is an explicit operator opt-in boundary for persisted mutations and server-side dry-run requests. The CLI accepts `--environment-profile` or `KIMERA_ENVIRONMENT_PROFILE`. The MCP server accepts the path only from server-process configuration or environment. MCP tool arguments cannot select the profile, credentials, cluster, namespace, caller, or mutation family. When no profile is supplied, legacy unguarded behavior remains unchanged.

The strict profile binds exact cluster and namespace UIDs, credential selection, caller predicates, mutation families, and object budget. It also binds deadlines, Dynatrace tenant origin, entity freshness, local state location, and a fixed measurement matrix. The raw profile bytes form the digest recorded in the durable run lock. Wildcards, parsed identity patterns, credential values, ambiguous credential modes, and unknown fields are invalid.

Guarded preflight uses the profile-selected credential source without ambient fallback. It verifies the live `kube-system` UID, namespace name and UID, exact caller identity through `SelfSubjectReview`, and exact permissions through `SelfSubjectAccessReview`. It also verifies fresh cluster and namespace entities in the configured Dynatrace tenant. Recovery skips tenant freshness but still verifies schema shape, credentials, environment identity, caller identity, creator continuity, and recovery permissions.

A ConfigMap lock in the authorized namespace serializes the run across processes. It records run phase, profile digest, active operation, and deadline. It does not record caller identity, tokens, object specifications, or baseline content. A later experiment joins only with unchanged profile bytes, open phase, the same run-creator username, and a free active-operation state. The local journal and baseline must be consistent, and caller predicates must still match. Local state is mandatory, so cluster visibility of the lock does not authorize cross-machine recovery.

Every guarded experiment object side effect receives a typed journal intent before the Kubernetes write. Composite operations reserve their full object budget before the first write. Run-created objects carry ownership labels and run-unique names when collision is possible. The guard denies deletion, replacement, adoption, or recreation of pre-existing objects. Event-collection deletion remains denied because it is irreversible. Deployment and Namespace patches are limited to typed paths with defined rollback semantics.

Cleanup restores typed in-place mutations and deletes only same-run objects. Verification compares object identity, typed desired state, controller convergence, measurement outcomes, residual labels, and pending operations against a semantic baseline. The lock is deleted only after every check passes, and absence is confirmed before closure. External drift blocks closure and is reported for operator resolution. Missing or inconsistent local state blocks automatic recovery and requires the documented manual boundary in the [environment guard runbook](environment-guard-runbook.md).

The guard reduces wrong-environment writes, parallel mutation, unaccounted residue, and false cleanup claims. It does not authenticate MCP callers, replace Kubernetes RBAC, prove application health, or provide autonomous cleanup after process death. Unguarded mode retains the legacy risks in this model.

## STRIDE design risks

These are design risks, not observed incidents. The environment-guard contract is the Python guard boundary. The Go-controller controls remain future work.

| STRIDE and boundary | Mitigation and residual risk |
| --- | --- |
| Spoofing (1, 5). A caller claims another identity or reuses approval. | Guarded preflight verifies exact caller predicates on every invocation and run-creator continuity for joins. It does not authenticate MCP clients or replace signed approval. The future controller verifies signed approval and consumes it once. |
| Tampering (2–5). Workload fields, proposals or stored records mislead decisions or cleanup. | The guard binds the raw profile digest, owner-only state, typed object identity, semantic baseline, and measurement matrix. External drift blocks closure instead of being corrected. Unguarded artifact handling and provenance still rely on the future digest-binding design. |
| Repudiation (1, 4, 5). A party disputes a request or completed change. | Journal v3 records typed per-object intent, outcome, and linked recovery operations. The lock deliberately excludes caller identity, and records are not signed approval receipts. The future design links authenticated approval, run, effect and cleanup receipts. |
| Information disclosure (2–4). Workload data or credentials leave their authorized audience. | Profiles name credential sources rather than credential values. Baselines exclude secret-capable content, and locks exclude caller identity, tokens, specifications, and baseline content. Lock run IDs and profile digests remain visible in the namespace. Users and permitted external services can still retain disclosed data. |
| Denial of service (1–3, 5). Repeated work, large responses or stalled dependencies consume capacity. | The guard bounds experiment object side effects, run lifetime, convergence waits, and concurrent object mutation. A blocked lock is intentional fail-closed behavior and can require operator recovery. Admission alone supplies no aggregate or runtime limit. Remote work may outlast cancellation. |
| Elevation of privilege (1, 2, 5). Caller data is mistaken for permission to read or change a target. | The guard binds exact environment identity, credentials, caller, permissions, mutation families, ownership, typed patch paths, and server-side dry-run admission. MCP arguments cannot choose that boundary. Unguarded legacy behavior remains available, and Python object privacy cannot prevent a hostile in-process bypass. |

- [ATT&CK T1552.007, Container API](https://attack.mitre.org/techniques/T1552/007/): restrict Kubernetes API access to credentials at boundary 2.
- [ATT&CK T1565.001, Stored Data Manipulation](https://attack.mitre.org/techniques/T1565/001/): verify artifact integrity and restrict writes at boundary 4.

## Future side-effect authority

The Go controller is the future side-effect authority, not a shipped control. Python proposes and reports. The approval issuer authenticates the approver separately from request submission. The controller verifies signature, issuer, audience, subject, expiry and revocation, then consumes the nonce in durable state. The receipt binds the authenticated subject, cluster and namespace identity, target UID, operation and plan digest. Caller-supplied identity and tool discovery cannot grant approval. Kubernetes still authorizes each API request under its acting identity.

Before each effect, Go must verify target, scope, current policy and the applicable budget. The operator sets finite hard ceilings for operations, mutations, elapsed time and concurrency. Requests and approvals can lower those ceilings. Go denies new work if a limit would be exceeded or if authorization or budget state is missing, invalid, expired or unverifiable.

Go reserves budget and a concurrency slot before starting work. At the deadline it stops new work and cancels in-flight work. The slot stays occupied until work stops. Retries and restarts keep the original deadline, scope and remaining budget. Durable effect receipts prevent repeating completed work. If the controller cannot reconcile an uncertain outcome, it denies another effect.

Cleanup uses separate, bounded authority for recorded run-owned resources and changes. It verifies object identity and ownership before undoing a change. It compares recovered state and health with the baseline before recording success. Cleanup failure preserves evidence and blocks further mutations on that target pending recovery.

The future evidence record links source, scope, time and version to a digest. Access-controlled storage retains redacted content and preserves receipts across restarts. An absent observation does not prove a control worked, and a finalizer does not prove cleanup finished.
