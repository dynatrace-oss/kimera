# Kimera threat model

Kimera's Python interfaces can read Kubernetes data, call external services, and reach side effects under their configured credentials. The executable admission contract covers one read-only namespace assessment and the five mutation families in the mutation admission contract. This model describes the candidate source and future design as of 2026-12-08. It makes no claims about any deployed environment.

## Actors, assets, and trust boundaries

Callers include CLI users, automation and Model Context Protocol (MCP) clients. Operators set configuration, credentials and limits. Kubernetes authenticates the Kubernetes client identity independently of the caller. In the future design, authenticated approvers authorize plans and a separate Go controller verifies approval before permitting side effects.

Protected assets include credentials and signing keys, workload state and availability, approved scope, reports, evidence and recovery records. The trust assumptions are intact installed code, packaged checks, and operator-controlled configuration and credentials. Caller arguments, workload contents, provider records, model responses and local input files carry data, not authority.

| Boundary | Data flow and trust change |
|---|---|
| 1. Caller ↔ Python | The [CLI](../../src/kimera/cli/__init__.py#L70-L130) accepts arguments and renders results. [MCP](../../src/kimera/mcp/server.py#L390-L398) accepts tool calls over stdio or Streamable HTTP. Its [server construction](../../src/kimera/mcp/server.py#L49-L69) does not configure MCP caller authentication. |
| 2. Python ↔ Kubernetes | The [client](../../src/kimera/container/core/k8s_client.py#L44-L74) uses in-cluster configuration or ambient kubeconfig. Existing Python paths can [write to Kubernetes](../../src/kimera/cli/manage.py#L146-L160). API responses bring [workload context](../../src/kimera/container/remediations/cluster_context.py#L38-L62) into Python. Authentication of the API server does not make object contents trusted instructions. |
| 3. Python ↔ providers and models | The [query adapter](../../src/kimera/cli/query.py#L54-L90) returns provider records. [Generation](../../src/kimera/container/remediations/generator.py#L142-L176) sends cluster context and any enrichment to the model backend. Provider data and generated proposals remain untrusted. [Local YAML checks](../../src/kimera/container/remediations/output_validation.py#L20-L54) check shape and required fields. They do not establish Kubernetes validity, policy compliance or approval. |
| 4. Python ↔ stored artifacts | Generation can [read findings from a file](../../src/kimera/cli/generate.py#L200-L213) and [write generated YAML](../../src/kimera/cli/generate.py#L169-L197). The [working-directory journal](../../src/kimera/container/core/journal.py#L25-L75) records selected actions without cluster or object UIDs. [Legacy revert](../../src/kimera/cli/manage.py#L50-L79) can clear the journal without verifying recovered state. |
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

## STRIDE design risks

These are design risks, not observed incidents. The future controls below are not shipped.

| STRIDE and boundary | Mitigation and residual risk |
|---|---|
| Spoofing (1, 5). A caller claims another identity or reuses approval. | The future controller verifies signed approval and consumes it once. The existing transport and assessment decision do not attest the caller. |
| Tampering (2–5). Workload fields, proposals or stored records mislead decisions or cleanup. | Admission validates the assessment request, not the underlying data. The future design binds plan and evidence digests, verifies them before use, and restricts artifact writes. Valid provenance cannot prove the source was correct. |
| Repudiation (1, 4, 5). A party disputes a request or completed change. | The future design links approval, run, effect and cleanup receipts. A local journal or stable admission reason alone does not establish who acted. |
| Information disclosure (2–4). Workload data or credentials leave their authorized audience. | Least-privilege credentials, minimized and redacted exports, and restricted storage limit exposure. Users and permitted external services can still retain disclosed data. |
| Denial of service (1–3, 5). Repeated work, large responses or stalled dependencies consume capacity. | Future runtime ceilings and cancellation limit work. Admission alone supplies no aggregate or runtime limit. Remote work may outlast cancellation. |
| Elevation of privilege (1, 2, 5). Caller data is mistaken for permission to read or change a target. | Future target binding, current policy checks and separate controller and runner permissions constrain effects. The local admission gate covers mutation paths but does not authenticate the caller. |

- [ATT&CK T1552.007, Container API](https://attack.mitre.org/techniques/T1552/007/): restrict Kubernetes API access to credentials at boundary 2.
- [ATT&CK T1565.001, Stored Data Manipulation](https://attack.mitre.org/techniques/T1565/001/): verify artifact integrity and restrict writes at boundary 4.

## Future side-effect authority

The Go controller is the future side-effect authority, not a shipped control. Python proposes and reports. The approval issuer authenticates the approver separately from request submission. The controller verifies signature, issuer, audience, subject, expiry and revocation, then consumes the nonce in durable state. The receipt binds the authenticated subject, cluster and namespace identity, target UID, operation and plan digest. Caller-supplied identity and tool discovery cannot grant approval. Kubernetes still authorizes each API request under its acting identity.

Before each effect, Go must verify target, scope, current policy and the applicable budget. The operator sets finite hard ceilings for operations, mutations, elapsed time and concurrency. Requests and approvals can lower those ceilings. Go denies new work if a limit would be exceeded or if authorization or budget state is missing, invalid, expired or unverifiable.

Go reserves budget and a concurrency slot before starting work. At the deadline it stops new work and cancels in-flight work. The slot stays occupied until work stops. Retries and restarts keep the original deadline, scope and remaining budget. Durable effect receipts prevent repeating completed work. If the controller cannot reconcile an uncertain outcome, it denies another effect.

Cleanup uses separate, bounded authority for recorded run-owned resources and changes. It verifies object identity and ownership before undoing a change. It compares recovered state and health with the baseline before recording success. Cleanup failure preserves evidence and blocks further mutations on that target pending recovery.

The future evidence record links source, scope, time and version to a digest. Access-controlled storage retains redacted content and preserves receipts across restarts. An absent observation does not prove a control worked, and a finalizer does not prove cleanup finished.
