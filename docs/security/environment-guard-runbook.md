# Environment guard runbook

Guarded execution is an explicit opt-in mode. It binds persisted mutations and server-side dry-run requests to one verified cluster, namespace, caller, Dynatrace tenant, and local run state. This runbook describes the approved `environment-guard-cleanup` contract as of 2026-12-22. It uses synthetic identifiers only and makes no claim about a live environment.

## Operating model

The CLI enables the guard through `--environment-profile` or `KIMERA_ENVIRONMENT_PROFILE`. The MCP server can receive the path only from server-process configuration or environment. Tool arguments never select the profile, credentials, cluster, namespace, caller, or mutation family.

Without a profile, legacy unguarded behavior remains unchanged. No default profile path is discovered. With a profile, the guard is additive to the local mutation policy. Both must permit the operation.

A guarded run has three write classes:

| Write class | Operator meaning |
| --- | --- |
| Guard infrastructure | Run lock and measurement-probe writes in baseline and post-cleanup verification. These writes consume no budget, are not journal operations, and remain available in any run phase. |
| Experiment mutation | A technique, exploit, validation probe, or admission validation write. Each object side effect consumes budget and receives one journal operation. |
| Recovery write | A restore, rollback, or deletion write for the same run. These writes are journaled but do not consume the experiment budget. |

The run lock is a ConfigMap in the authorized namespace. Its name derives from the verified cluster UID and namespace UID. It records the run ID, phase, raw profile digest, active-operation state, and run-deadline expiry. It does not contain usernames, identity extras, tokens, object specifications, or baseline content.

Guarded journal and baseline files live under the profile's state directory, keyed by the verified environment identity. The process working directory does not select or bypass this state. The lock survives process exit, and no autonomous controller cleans up after a killed process.

## Build an environment profile

The tracked [synthetic example profile](../../examples/environment-profile.yaml) shows the complete schema. A real profile is local operator data and remains outside version control.

The strict YAML document has `schema_version: 1` and these fields:

| Field | Required content |
| --- | --- |
| `valid_until` | RFC 3339 timestamp with an explicit timezone. A timestamp equal to the current UTC time is expired. |
| `cluster.uid` | UID of the cluster's `kube-system` Namespace object. |
| `namespace.name` | Exact authorized namespace name. |
| `namespace.uid` | UID of that exact Namespace object. A recreated namespace has a different UID and is not authorized. |
| `credentials` | Exactly one credential mode: `kubeconfig` with `path` and `context`, or `in_cluster` as an empty mapping. |
| `caller` | Exact username or at least one exact identity-extra predicate. Groups can be additional required predicates but cannot be the only strong identity. |
| `mutation_families` | A subset of `mutate_deployment`, `mutate_network_policy`, `mutate_rbac`, `mutate_namespace`, and `run_probe_pod`. |
| `max_operations` | Positive integer cumulative object-side-effect budget for experiment mutations in one run. |
| `run_deadline_seconds` | Positive integer lifetime of the run in seconds, measured from lock creation. |
| `convergence_deadline_seconds` | Positive integer bound in seconds for each controller wait or measurement stabilization wait. |
| `dynatrace.origin` | HTTPS tenant origin only, without credentials, API path, query, or fragment. |
| `dynatrace.token_env` | Name of the environment variable containing the bearer token. The profile never contains the token. |
| `dynatrace.max_entity_age_seconds` | Positive integer maximum age in seconds of cluster and namespace entity `lastSeenTms` values. |
| `state_dir` | Absolute canonical path for local run state. |
| `measurement_matrix.measurements` | Fixed measurements covering `application`, `cloud_metadata`, `kubernetes_api`, and `cross_namespace`. |

The loader rejects unknown fields, duplicate or merge keys, missing fields, wrong types, and ambiguous credential selection. It rejects wildcard or ARN-pattern caller predicates, credential-value fields, and malformed token variable names. It also rejects non-positive limits, non-HTTPS tenant origins, relative state paths, and invalid measurement definitions. Rejection occurs before Kubernetes or Dynatrace API access.

Each measurement has a unique stable `name`, one exact `category`, protocol `tcp` or `http`, destination, and port from 1 through 65535. It also has positive integer `timeout_seconds`, non-negative integer `retries`, and execution point `operator` or `run_probe`. HTTP measurements use GET and require a `path` beginning with `/`. The three negative-control categories must use `run_probe` because they measure reachability from inside the cluster.

The example measurement destinations are synthetic. An operator profile needs measurements that represent the application under test and the negative controls mandated for that environment.

## Select credentials

Kubeconfig mode requires an explicit file path and context:

```yaml
credentials:
  kubeconfig:
    path: "/tmp/kimera-example-kubeconfig"
    context: "example-context"
```

In-cluster mode uses an empty mapping:

```yaml
credentials:
  in_cluster: {}
```

Exactly one mode is valid. Guarded execution never falls back to an ambient kubeconfig, current context, or different in-cluster credential. Every invocation re-resolves the selected source. If a modified kubeconfig context reaches a different cluster, the live cluster UID mismatch fails closed before a write.

The API client and deployment rollback subprocess use the same verified credential source. In kubeconfig mode, rollback receives the selected kubeconfig path and context. Unguarded rollback keeps legacy ambient behavior.

The Dynatrace bearer token is read only from the environment variable named by `dynatrace.token_env`. The synthetic example uses `KIMERA_EXAMPLE_DT_TOKEN`. A missing variable, authentication failure, or authorization failure denies experiment admission.

## Preflight failure classes

Every preflight failure fails closed before the first write. The operator corrects the cause outside Kimera and repeats the invocation. The profile file must remain byte-for-byte unchanged during a run because the lock records the raw-file SHA-256 digest.

| Failure class | Causes and required correction |
| --- | --- |
| Profile document invalid | The file is unreadable, non-UTF-8, malformed YAML, not a mapping, or has unknown, duplicate, merged, missing, or wrongly typed fields. The operator corrects the document before any API call. |
| Profile expired for experiment admission | `valid_until` is in the past or equal to the current UTC time. The operator issues a new profile for a new experiment run. Expiry does not block matching recovery. |
| Caller predicate invalid | The profile uses a wildcard, pattern, parsed ARN, malformed extra key, duplicate extra value, group-only authorization, or no exact username or extra predicate. The operator replaces it with exact predicates. |
| Credential selection invalid | Both modes are present, neither mode is present, a kubeconfig path or context is missing, or a credential-value field appears in the profile. The operator selects exactly one mode and keeps credential values outside the profile. |
| Credential source unusable | The selected kubeconfig context does not exist, or the selected transport cannot reach the API. The operator repairs the selected source rather than relying on ambient fallback. |
| Environment identity mismatch | The target namespace differs from the profile, the namespace lookup fails, the `kube-system` UID differs, the namespace name differs, or the namespace UID differs. The operator corrects the profile or credential selection. A recreated namespace requires a new profile. |
| Authenticated caller mismatch | `SelfSubjectReview` errors or returns malformed identity; the username, required group, or configured extra values do not match; live extra keys collide after lowercasing; or live extra values contain duplicates. The operator uses the authorized identity or corrects the profile. |
| Run-creator continuity failure | The caller satisfies profile predicates but has a different username from the run creator recorded in local state. The original creator performs recovery or mutation joins. |
| Kubernetes permission failure | `SelfSubjectAccessReview` errors, returns a malformed response, or denies any permission required by an enabled family or guard operation. The operator grants the exact missing permission or removes the family from a new profile. |
| Dynatrace tenant binding failure | The token variable is missing, the API returns 401 or 403, the API is unavailable or times out, the response or paging is malformed, no entity or multiple entities match, entity data is stale, or the namespace entity is not linked to the verified cluster. The operator repairs monitoring, credentials, or the profile. |
| Local state integrity failure | The state directory or file is missing, unreadable, corrupt, symlinked, group-writable, world-writable, owned by another user, canonically inconsistent, or internally inconsistent. Missing state is never treated as cleanliness. |
| Run admission failure | The durable lock belongs to another profile digest, the run phase is not open, the active-operation state is occupied, local state is inconsistent, the run deadline expired, or the remaining experiment budget is insufficient. The operator retries after the active operation is released, completes recovery, or chooses a different authorized cluster and namespace. |

Server-side dry-run uses experiment admission, including Dynatrace freshness, but opens no run, writes no object operation, and consumes no budget. It is denied when an existing lock is incompatible. Client-side dry-run performs no Kubernetes write and remains unguarded.

Budget accounting after a restart is conservative: a composite write whose durable journal evidence is ambiguous counts as consumed even when the process died before completing every object. This overcounts at most once per interrupted composite and never over-admits. Exact accounting would require a reservation identifier the frozen journal schema does not carry; treat the remaining budget of a rejoined run as approximate in the safe direction.

After preflight, baseline capture and measurement can still block the first experiment mutation. An incomplete inventory, a capture beyond the convergence deadline, or an `unknown` baseline measurement is a fail-closed result. Negative-control outcomes such as `closed` or `unreachable` are valid measurements. Only `unknown` blocks.

## Normal guarded revert

The normal path uses the same machine, the unchanged profile file, and the complete local state directory. The operator runs guarded revert for the authorized namespace:

```bash
kimera -n example --environment-profile examples/environment-profile.yaml revert
```

Guarded revert enters recovery admission rather than experiment admission. It verifies schema shape, credentials, exact cluster and namespace identity, caller identity, creator continuity, and recovery permissions. It reconciles uncertain journal operations by observing live objects. It restores typed Deployment and Namespace mutations and deletes objects created by the run in reverse order. Each recovery operation is linked to the experiment operation it reverses.

Cleanup verification then requires all of these conditions:

- Run-owned objects other than the active lock are absent.
- Baseline object UIDs are unchanged.
- No new unowned Deployment, NetworkPolicy, ServiceAccount, Role, or RoleBinding appeared.
- Typed desired-state fields match the semantic baseline.
- Controllers converged within their individual deadlines.
- The fixed measurement matrix matches the baseline and has no `unknown` outcome.
- No residual run labels or pending journal operations remain.
- No journaled object was replaced by an object with the same name and a different UID.

Only after those checks pass does the guard delete the lock and confirm its absence. The lock deletion is the final cleanup write. A convergence timeout, uncertain operation, unknown measurement, residual object, or semantic difference leaves the run open or recovery-required.

A zero exit status is not proof that application state or desired state was restored. A legacy revert or rollback subprocess can exit zero after issuing a request without proving the resulting state. Even when guarded recovery reports closure, lock absence is guard completion evidence rather than independent proof of correct application behavior. The operator validates application health and business state through evidence outside the lock.

## Recovery-required state

A run enters or remains in `recovery-required` after any of these conditions:

- Cleanup is incomplete, a write is uncertain, a composite write is partial, or an HTTP 409 conflict follows earlier writes.
- The run deadline expires with unreverted writes.
- Local state is missing or inconsistent, verification fails, a controller wait times out, or a post-cleanup measurement is unknown.
- External drift or object replacement is present, or the process terminates before verification.

The state blocks later experiment mutations. Recovery writes remain available in `open`, `cleaning`, and `recovery-required` when they belong to the same run. Process exit does not release the lock or clear an occupied active-operation state.

The operator uses the unchanged profile on the machine holding the complete local state and repeats guarded revert. Recovery reads the active operation and journal, observes object state, and never replays an uncertain write. If verification fails, the structured result carries the run ID, state, residual object references, pending operation IDs, failed checks, and manual-recovery flag. The operator resolves the named cause outside Kimera and repeats recovery.

## Interpret residue

Recovery reports exact object references when identity is known. A reference carries API version, kind, name, namespace, scope, UID, and resourceVersion. Unknown components are explicit nulls. Null means the record does not prove that component. It never means the object is absent.

| Observation | Interpretation and operator response |
| --- | --- |
| Object with `app.kubernetes.io/managed-by=kimera` and the run ID label | Run-labelled residue. Automatic recovery can delete it only when the journaled identity proves same-run ownership. |
| Journaled object absent | Expected final state for a created object after deletion. Verification still checks every other condition. |
| Same API version, kind, namespace, and name with a different UID | Replacement or external residue. Kimera does not delete it. The operator reconciles it outside Kimera. |
| Same object name without the run label | Possible external object or replacement. Kimera does not adopt it. The operator establishes ownership independently. |
| Baseline object UID changed | The pre-existing object was deleted or replaced. Automatic correction is unsafe and the run remains blocked. |
| Typed baseline field differs | Semantic drift or incomplete restoration. The report names the object and field path. |
| New unowned baseline-kind object | External drift even when it has no run label. Kimera does not delete it. |
| Pending operation ID | The intent or outcome is unresolved. Automatic recovery reconciles it only when typed identity is sufficient. |
| Null kind, name, or scope in a pending migrated operation | Identity-incomplete legacy state. Automatic recovery does not guess the object. Manual recovery is required. |

Residual object values never include object specifications, secret values, or secret-derived hashes. The report identifies objects and typed field paths without exposing secret-capable content.

## Expiration during recovery

Profile expiry, run-deadline expiry, exhausted experiment budget, and Dynatrace unavailability block new experiment mutations. They do not block recovery for the same lock and unchanged raw profile digest. Recovery admission still validates schema shape, credential selection, exact cluster and namespace identity, caller identity, and creator continuity. It also validates the permissions needed to restore and delete objects.

Dynatrace freshness is not evaluated during recovery. An outage is reported, but it does not trap residue. Recovery relaxation never authorizes a new experiment or a non-recovery mutation.

The digest covers the exact profile bytes. Reformatting or editing the file during a run changes the digest and prevents a join or relaxed recovery. An expired run therefore requires the unchanged file, not a repaired copy.

## Missing local state and manual recovery

Automatic recovery requires the complete local journal and baseline state for the run. Missing, unreadable, corrupt, or inconsistent state blocks automatic recovery. It is not evidence of a clean environment.

Manual recovery is the supported boundary when authoritative local state is unavailable:

1. The operator preserves the lock object and does not delete it directly.
2. The operator inspects the authorized namespace for run-labelled objects and the references in any available recovery output.
3. The operator independently establishes which objects the run created. Available evidence includes deployment history, change records, and cluster inventory.
4. The operator deletes only objects proven to be run-owned. Objects with uncertain ownership, missing labels, or replaced UIDs remain untouched.
5. The operator restores typed Deployment fields and the three pod-security Namespace labels using independent evidence.
6. The operator independently repeats the fixed measurement matrix and compares application and negative-control outcomes with the pre-run evidence.
7. After residue removal and independent verification, the operator invokes the explicit manual-recovery completion command. The invocation uses the unchanged profile and the acknowledgement that automatic object accounting was unavailable.
8. The command performs final verification before deleting the lock. Without the acknowledgement, it refuses to delete the lock.

Lock deletion outside that command and verification is outside the supported recovery path. Deleting the lock removes the blocking mechanism without proving object restoration, measurement equality, or application health.

## External drift

External drift is any outside change that prevents the baseline comparison from proving restoration. Examples include a changed NetworkPolicy spec, changed Role rules or RoleBinding subjects, and a replaced Deployment. Drift also includes a new unowned baseline-kind object or a recreated object using a journaled run-owned name.

Kimera never deletes, recreates, adopts, or overwrites an unowned or externally changed object. Recovery reports the object and field path and keeps the run in `recovery-required`. The operator resolves the drift outside Kimera by restoring the baseline state or removing the external object when that is the correct environment decision. A later explicit recovery invocation re-runs verification and can close the run only when every check passes.

The contract has no mechanism for blessing drift as the new baseline. Closing the run requires semantic equality with the original baseline.

## Cross-machine state loss

A second machine can observe the cluster lock. It cannot join or automatically recover the run without the complete matching local journal and baseline state. Copying or sharing the state directory between machines is unsupported.

If the original machine or state directory is lost, manual recovery is the only supported path. The operator uses the unchanged profile and independent cluster evidence. Exact caller predicates, Kubernetes environment identity, and permission checks still apply.

The state directory is local authoritative state. It must be owned by the effective user, inaccessible to group and other users, non-symlinked, and canonically identical to the configured path. Non-POSIX platforms are unsupported for guarded runs.
