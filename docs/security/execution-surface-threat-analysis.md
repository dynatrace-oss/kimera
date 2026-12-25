# Execution surface threat analysis

## Scope

`tests/audit/execution_migration_matrix.json` v2 classifies 157 execution-surface rows.
The inventory contains 95 YAML rows and 62 Python rows.
It includes 38 YAML command probes and one Python Redis command probe.
It also contains 20 typed YAML probes, three typed Python probes, 34 declared API operations, four embedded workload commands, five conservative unresolved vector rows, and two Helm template argv rows.

`tests/audit/execution_migration_checker.py` enumerates YAML, Python AST, and Helm template text without importing product code.
It scans Python below `src/kimera`, top-level YAML in `src/kimera/config/techniques` and `src/kimera/config/exploits`, and Helm templates in `deploy/helm/kimera/templates`.
The scanner reads referenced defaults from `deploy/helm/kimera/values.yaml`.
`tests/audit/execution_lexical_sweep.py` applies independent raw-spelling rules and separate ConfigMap and Helm extraction.
Every lexical hit must match scanner coverage or an exact adjudicated false positive.
`tests/audit/test_execution_migration_drift.py` fails on missing rows, stale rows, kind drift, fingerprint drift, or lexical disagreement.
The primitive call-site inventory in `tests/audit/execution_surface_inventory.json` remains a separate backstop.
This analysis does not score authorized test capability as a product vulnerability.
It evaluates migration risk in the testing tool itself.

`deploy/helm/kimera` is inside this inventory because the chart runs the legacy Python scanner or MCP server in-cluster.
The Job template embeds `kimera -n <targetNamespace> assess --json` by default. The Deployment template embeds `kimera-mcp --http`.
TICKET owns migration sequencing and deprecation planning for this legacy scanner chart. TICKET is not the owner of these artifacts.

## Enumeration limits

- The goal is zero silence for visible constructor-shaped assembly and execution-bearing shell text in the scan roots.
- A visible `command` or `args` vector spelling produces at least an unresolved row, even when workload evidence is absent or in another function.
- Zero silence does not mean correct classification, object flow, mutation ordering, or reachability.
- Agreement between two static mechanisms is evidence, not a completeness proof.
- Lexical agreement is hit-to-row only. Module-scope, class-scope, unresolved ConfigMap fallback, and some mutation rows can be scanner-only.
- Files outside the fixed scan roots, including prompt templates, are not enumerated.
- Helm template scanning covers embedded workload `command` and `args` argv plus referenced values. Other template resource data is packaging input under this inventory.
- Generated Python or YAML outside the scanned tree is not enumerated. Runtime exploit documents are represented only by generation, application, and patch-sink rows.
- Computed dispatch, opaque builders, unresolved mutation keys, and metaclass-generated calls can remain invisible when no `command` or `args` spelling exists.
- Constructor zero-silence covers visible vector entries in dictionaries, `dict(...)`, Kubernetes V1 constructors, arbitrary call keywords, mutation assignments, vector mutation methods, mutation calls, nested vector element writes, destructured mutation targets, fallback key use, vector-shaped class fields, and visible generated positional constructor arguments.
- That coverage applies in functions, module and class scope, and lambda expressions. Constructor rows classify workload type only when evidence correlates in the same function. Other visible vector rows remain conservative unresolved rows.
- JSON Patch zero-silence covers whole vector paths and array-element, append, or nested paths below `command` or `args` in container, init-container, and ephemeral-container scopes. It covers visible YAML operations, Python dictionary or `dict(...)` operations, bounded indirect keys, path mutation, and update-style mutation.
- Probe-shaped Python zero-silence covers direct dictionaries, `dict(...)`, comprehensions, bounded type constants and indirect keys, mutation forms, payload mutation on the same visible object, and functions returning visible probe shapes. Command types and typed probes produce rows even without payload keys. Unresolved probe-shaped types produce rows when payload evidence is visible.
- Workload construction without visible vector spelling is outside the matrix because the inventory covers executable argv, not object construction.
- Key definitions, vector reads, and vector deletes do not by themselves prove assembly. Opaque or unresolved probe `type` dictionaries without payload evidence do not prove probe construction. Bare known command or typed probe types still produce rows.
- Constructor correlation is function-level and conservative. It does not prove object flow, mutation order, assignment order, or reachability.
- Kind and probe-type resolution covers literal strings, constant-only f-strings and concatenation, and one singly assigned module or local constant.
- Unresolved or unrecognized workload kinds produce unresolved constructor and vector rows when workload structure is visible in a constructor function.
- Command-vector resolution follows one indirection to a single top-level module constant, a single same-function assignment, or a no-argument top-level same-module helper with exactly one direct vector return.
- Alias chains, nested or cross-module helpers, parameterized helpers, attributes, subscripts, destructuring, multiple assignments, conditional rebinding, and multiple helper returns are unresolved.
- Global or nonlocal rebinding inside nested scopes, decorated helpers, helper-name reassignment, and nested-function assignment-expression defaults can misclassify a vector as resolved. The row still exists.
- Positional binding covers generated dataclass and NamedTuple constructors when visible field order is available, plus the repository `CommandResult` positional form. Inheritance, custom initializer order, keyword-only fields, import aliases, and cross-module name collisions are not proven.
- Computed or runtime-generated patch paths outside visible YAML or Python patch constructors are outside the visible-shape guarantee.
- Encoded or runtime-formatted shell text cannot have final command words classified when those words are not visible. ConfigMap data still produces an unresolved row.
- A non-whitespace string value under a `run` or `script` key is a row inside and outside ConfigMaps, except inside probe-list paths.
- Every non-whitespace string under any other ConfigMap `data`, `stringData`, or `binaryData` key produces a row. Shell-shaped values are embedded-shell rows. Other values are unresolved rows.
- Shell structure includes grouping parentheses and negation markers. Uppercase, mixed-case, encoded, compressed, or out-of-class commands can be misclassified, but not silently omitted.
- Module-local execution-primitive alias resolution is limited. Cross-module reassignment can remain unresolved. Conditional constant rebinding can misclassify kubectl use as a local subprocess.
- Opaque effect construction can hide writer-created probe ownership. Visible constructor-shaped assembly still produces an unresolved row.

## In-repository construction idiom inventory

“Row-producing” means the scanner emits at least one matrix row for the visible shape. “Boundary” means no row is correct for the current non-executable or opaque shape. Fixture references are regression coverage, not runtime reachability proof.

| Idiom | In-repository evidence | Coverage |
| --- | --- | --- |
| Static exploit JSON Patch operations | `src/kimera/config/exploits/dangerous-capabilities.yaml:180`, `host-namespace-sharing.yaml:230`, `missing-resource-limits.yaml:139`, `privileged-containers.yaml:138` | Boundary today because the paths mutate security context, host namespaces, or resources. Whole-vector, element, append, and nested vector forms are row-producing at `tests/audit/test_execution_migration_drift.py:895`. |
| Python JSON Patch operation literals | `src/kimera/container/make_vulnerable/rbac_abuse.py:82-99`; metadata labels at `src/kimera/core/api_executor_writes.py:162-171` | Boundary today because the paths mutate service-account or metadata fields. Python vector operations, indirect keys, path mutation, and update forms are row-producing at `tests/audit/test_execution_migration_drift.py:940`. |
| Probe filesystem `path` fields | Examples include `src/kimera/config/exploits/dangerous-capabilities.yaml:57` and `missing-resource-limits.yaml:50` | Boundary. These are typed-probe filesystem inputs, not RFC 6902 operations. They are covered by their probe rows. |
| Non-patch JSON Pointer diagnostics | `/metadata/uid` at `src/kimera/container/environment/baseline_compare.py:61` and `cleanup_verifier.py:90`; manifest references at `src/kimera/container/integrations/kubescape/relevancy.py:169` | Boundary. These strings are identity or evidence locators, not patch operations. |
| Generated exploit patch channel | `src/kimera/container/remediations/resource_apply.py:81-103`; validation at `output_validation.py:56-72`; sink at `k8s_client.py:139-154` | Row-producing at validation, application, and patch sink. Runtime LLM patch content remains outside static enumeration. Regression: `tests/audit/test_execution_migration_drift.py:1299`. |
| `CommandResult` vector metadata | Field at `src/kimera/domain/models.py:100-110`; keyword construction at `container/core/command.py:55-78` | Row-producing for the vector-shaped field and each keyword construction. Regression: `tests/audit/test_execution_migration_drift.py:1026`. |
| Positional vector constructors | `CommandResult` is the repository vector result type whose positional constructor form must remain visible if introduced. Dataclass and NamedTuple positional forms are valid Python constructor idioms. | Row-producing when visible field order exists. Regression: `tests/audit/test_execution_migration_drift.py:1026`. |
| Scalar or non-vector declarative fields | `TimeoutConfig.command: int` at `src/kimera/application/config/schemas.py:134-146`; non-vector NamedTuple composition at `src/kimera/core/policy.py:38-42` | Documented boundary. No execution-vector row. Regression: `tests/audit/test_execution_migration_drift.py:1256`. |
| YAML typed and command probes | `src/kimera/config/exploits/*.yaml`; `src/kimera/config/techniques/*.yaml` exec probes | Row-producing as typed probe, command probe, or embedded shell rows. Regression: `tests/audit/test_execution_migration_drift.py:56-76`. |
| Declared YAML API operations | All 34 `execution.api_calls` entries; examples at `src/kimera/config/techniques/C2-secret-enumeration.yaml:30-36` and `P1-cronjob-persistence.yaml:21-49` | Row-producing as `kubernetes-api-operation`. Embedded argv inside operation bodies is separately rowed. |
| Python inline probe dictionaries | DNS at `src/kimera/container/make_vulnerable/network_policy_probes.py:130`; lateral probes at `:162-179`; data-store probes at `:187-214` | Row-producing for typed probes, raw command probes, bounded constants and indirect keys, mutation forms, comprehensions, and unresolved probe-shaped types. Regression: `tests/audit/test_execution_migration_drift.py:1103`. |
| Probe constructor and adapter call sites | `build_data_store_probe_list` at `network_policy_probes.py:146`; exploit invocation at `missing_network_policies.py:190-214`; YAML adaptation at `test_loader.py:65-84`; technique adaptation at `technique_engine.py:111-125` | Row-producing as dynamic construction or composition. Constructor detection is shape-based, not tied to `build_data_store_probes`. Forwarding calls are covered by their visible callee rows. |
| Probe compilation and execution | `probe_runner.py:37-58` and `:266-269`; execution at `probe_execution.py:125-139` | Row-producing for generators, command escape hatches, script composition, and pod execution. |
| Measurement TCP and HTTP shell constructors | `src/kimera/container/environment/measurement_probe.py:77-102` | Row-producing as dynamic command construction and prelude composition. Probe pod argv rows are separate. |
| Central local subprocess assembly | `run_command` at `src/kimera/container/core/command.py:29-78` | Row-producing at the subprocess sink and result metadata constructors. Regression: `tests/audit/test_execution_migration_drift.py:45-54`. |
| kubectl rollback assembly | Conditional argv mutation and execution at `src/kimera/container/core/k8s_client.py:236-250` | Row-producing at the kubectl sink. Segment mutations do not need separate rows when the visible assembled vector reaches the sink. |
| Claude CLI subprocess assembly | Fixed argv construction and execution at `src/kimera/core/llm.py:196-218` | Row-producing at the direct subprocess sink. Operator-controlled prompt text is not shell-expanded there. |
| Pod-exec vector assembly | `/bin/sh -c` vector at `src/kimera/container/core/k8s_exec.py:43-60`; wrapper at `k8s_client.py:109-117`; call sites include `technique_engine.py:125`, `netpol_probe.py:98`, `probe_execution.py:128`, `scanner.py:213-228`, and `measurement_execution.py:113-120` | Row-producing at each execution call and at script or prelude construction. |
| Embedded workload argv constructors | Admission pods at `src/kimera/container/validation/admission_cases.py:109-156`; probe pods at `src/kimera/container/validation/netpol_probe_manifest.py:39-60` and `src/kimera/container/environment/measurement_probe.py:39-76`; CronJob YAML technique bodies | Row-producing as embedded workload command rows. Broader constructor forms use `tests/audit/test_execution_migration_drift.py:335`. |
| Helm embedded argv | `deploy/helm/kimera/templates/job.yaml:29-35`; `deployment.yaml:31-32` | Row-producing as deployment-template argv rows. Migration ownership is recorded in the matrix. |
| Opaque construction boundaries | Computed patch paths, opaque builders, unrelated `type` dictionaries, unresolved mutation keys, and payload-free opaque or unresolved probe types | No row is required when no visible executable or probe shape exists. Unresolved probe types fail closed when payload evidence is visible. Regression: `tests/audit/test_execution_migration_drift.py:1256`. |

## Shared execution hazards

| Hazard | Evidence | Security effect |
| --- | --- | --- |
| Unquoted parameter substitution | `src/kimera/core/technique_engine.py:146-163` | Technique parameters can alter shell meaning |
| Raw command passthrough | `src/kimera/container/make_vulnerable/probe_runner.py:267-269` | YAML can execute unrestricted shell |
| Shell transport | `src/kimera/container/core/k8s_exec.py:43-60` | Every pod exec gains shell expansion and shell builtins |
| Combined output stream | `src/kimera/container/core/k8s_exec.py:61-77` | stdout and stderr lose stream and exit-status context |
| Generic exploit loop | `src/kimera/container/make_vulnerable/probe_execution.py:125-139` | Every test receives the prelude and runs as one shell string |
| Tool-dependent helpers | `src/kimera/container/make_vulnerable/probe_prelude.py:20-163` | Results depend on `nc`, Bash, DNS tools, `curl`, or `wget` |
| Fixed-name probe replacement | `src/kimera/container/validation/netpol_probe.py:43-50` | A name conflict deletes an existing pod before retry |
| Admission workload payload | `src/kimera/container/validation/admission_cases.py:109-156` | Every dry-run pod carries fixed busybox `sleep 1` argv |
| Writer-created measurement probe | `src/kimera/container/environment/measurement_execution.py:86-101` | Probe creation and deletion depend on writer semantics |
| Generated patch validation | `src/kimera/container/remediations/output_validation.py:56-72` | Patch operations, paths, and values are unrestricted |
| Generated patch rollout | `src/kimera/container/core/k8s_client.py:119-154` | Command or args patches can execute after workload rollout |
| kubectl rollback | `src/kimera/container/core/k8s_client.py:236-250` | Local kubectl credentials control rollback execution |
| Helm scan Job argv | `deploy/helm/kimera/templates/job.yaml:29-35` | Legacy Python scanner runs in-cluster with operator-controlled args |
| Helm MCP argv | `deploy/helm/kimera/templates/deployment.yaml:31-32` | Legacy Python MCP server remains persistent in server mode |

## api-observation — 43 rows

### Attacker gain today

- API reads expose secret names, ConfigMap keys, RBAC bindings, admission webhooks, and workload topology.
- In-pod fragments use mounted service-account tokens to list service accounts, secrets, deployments, and pods.
- `src/kimera/config/exploits/rbac-abuse.yaml:85-101` prints secret names after a token-authenticated API read.
- `src/kimera/core/api_executor_probes.py:68-90` maps dangerous permissions through SelfSubjectAccessReview.
- Host namespace and resource-limit shell checks often infer state that the pod spec already declares.

### What migration removes

- Shell HTTP clients inside workload pods.
- Token handling in exploit fragments.
- Manual JSON scraping and marker matching.
- Runtime probes whose claims are already control-plane state.

### Residual risk

- Observed data remains sensitive attack-planning data.
- Runner identity can differ from the workload service account being modeled.
- Secret and ConfigMap results must remain metadata-only.
- Workload inventory must retain security-posture fields, not only counts.
- `R8` declares `permission_checks`, but the API dispatcher does not consume that parameter.
- API denial, missing resources, and enforcement failure still need distinct result states.
- `rbac-abuse` moves to API observation. Its current list-only tests do not prove `pods/exec` or patch permission.

## server-side-dry-run — 14 rows

### Attacker gain today

- `DE1` deletes all namespace events through `delete_collection_namespaced_event` at `src/kimera/core/api_executor_writes.py:44-56`.
- `DE2` patches Pod Security Admission labels at `src/kimera/core/api_executor_writes.py:94-99`.
- Declared CronJob, service-account, backdoor-pod, label, and ephemeral-container writes would persist if implemented.
- `src/kimera/core/api_executor_writes.py:175-183` currently fails those create operations closed.
- Admission test pods carry fixed `sleep 1` argv, although server-side dry-run prevents execution.

### What migration removes

- Persistent backdoor objects.
- Defense-evasion deletion.
- Security-label weakening.
- Cleanup dependence after destructive demonstrations.
- Execution of admission test payloads.

### Residual risk

- Dry-run still requires write permission on the tested resource.
- Dry-run still reaches admission webhooks.
- A defective webhook can retain side effects outside the API object store.
- Admission acceptance does not prove that the workload would run successfully.
- The fixed admission payload must remain non-persisted and non-sensitive.
- Delete-collection dry-run support needs explicit operation coverage before migration.

## purpose-built-probe — 35 rows

### Attacker gain today

- Shell probes map DNS names, TCP reachability, cloud metadata access, application endpoints, and data stores.
- `src/kimera/container/make_vulnerable/network_policy_probes.py:187-214` sends a real Redis `DBSIZE` command.
- `src/kimera/config/techniques/C5-metadata-ssrf.yaml:35-49` probes cloud metadata and can print an IAM role name.
- `src/kimera/container/validation/netpol_probe.py:96-105` execs a prelude-backed shell command into a probe pod.
- Measurement probes sleep for up to 300 seconds so later exec measurements can run.

### What migration removes

- Arbitrary shell access in probe pods.
- Dependency on image-provided network tools.
- Free-form protocol payloads.
- Unbounded response-body collection.
- General-purpose keepalive containers where a fixed probe can own measurement behavior.

### Residual risk

- The probe still creates network traffic that a defender or attacker can observe.
- Probe labels and identity can change the measured network policy result.
- Broad target input can turn a fixed connectivity probe into a scanner.
- Probe image supply-chain compromise becomes a privileged measurement-path risk.
- Legacy writer conflict handling returns the manifest identity on HTTP 409 without proving object ownership.
- The guarded writer rejects that conflict. Migration must not preserve the legacy ambiguity.
- `UNKNOWN` must remain distinct from blocked or unreachable states.

## approved-container-context-probe — 32 rows

### Attacker gain today

- Shell fragments read service-account tokens, environment keys, capabilities, process state, and host-visible files.
- `src/kimera/config/exploits/host-namespace-sharing.yaml:155-183` prints token prefixes from other process roots.
- `src/kimera/config/exploits/dangerous-capabilities.yaml:78-101` mounts tmpfs or debugfs as proof.
- `src/kimera/config/exploits/dangerous-capabilities.yaml:140-152` creates a dummy network interface as proof.
- Runtime assessment executes `id` and reads capability bits at `src/kimera/container/assessment/scanner.py:213-228`.

### What migration removes

- Arbitrary shell in the assessed container context.
- Collection of host file contents and token material.
- Hand-written mount, network-interface, and process-inspection commands.
- Evidence encoded only as unstructured shell output.

### Residual risk

- The approved probe still observes a sensitive container context.
- Boundary probes can still perform controlled writes or mounts.
- Cleanup must be verified after every active boundary check.
- Runtime layout differences can create false negative or false positive evidence.
- Approval must cover probe image, arguments, capabilities, namespaces, and result schema.

## removal — 33 rows

### Attacker gain today

- The generic `/bin/sh -c` path executes arbitrary text with target-container privileges.
- `type: command` bypasses every typed probe constraint.
- Generated exploit YAML can patch container `command` or `args`, including array elements or append positions, because validation checks only target and patch presence.
- The unguarded apply path passes those patches to the deployment client. Rollout can execute the replacement workload.
- The guarded validator rejects unapproved patch paths at `src/kimera/container/mutation/effect_validation.py:121-127`.
  The unguarded CLI path remains supported.
- kubectl rollback depends on local binaries and credentials.
- Resource demonstrations allocate memory, burn CPU, and create processes.
- Shell cleanup is best-effort and branch-dependent at `src/kimera/config/exploits/missing-resource-limits.yaml:87-127`.
- Helm job mode runs the legacy Python scanner in-cluster with the chart service account and operator-controlled args.
- The chart service account can read every Secret cluster-wide and write pods, pod exec, deployments, and network policies in the target namespace. That write grant is not dry-run-only.
- Helm server mode keeps the legacy Python MCP server persistent. A reachable endpoint serves MCP tools without authentication.
- The default chart image tag does not match the package version, and this tree has no image-publish workflow.

### What migration removes

- The free-form technique and exploit execution spine.
- The raw command escape hatch.
- The unguarded generated-patch path to workload command execution.
- The direct kubectl subprocess.
- Impact demonstrations that prove no additional control property.
- Operator use of the local Claude CLI as part of validation execution.
- The legacy Helm scan Job argv. TICKET owns migration sequencing and deprecation planning for any scan-Job successor.
- The legacy Helm MCP server argv, unless the migration gate admits an operator-owned replacement.

### Residual risk

- Removed machinery must not remain reachable as a compatibility fallback.
- Evidence migrated to another target must not be reimplemented through shell.
- Guarded deployment mutation must retain the approved-path constraint.
- Python-only LLM enrichment remains outside operator validation and stays under the primitive audit inventory.
- Legacy YAML migration needs diagnostics rather than silent execution refusal.
- The scan Job TTL deletes finished Job objects, but pod logs remain the only scan-result channel before deletion.
- The MCP Deployment has no TTL. Its default localhost binding can make the Service unreachable, while any working exposure lacks authentication.
- The Deployment sets `KIMERA_TARGET_NAMESPACE`, but the legacy source does not read it. Server-mode namespace selection remains operator responsibility.
- Five unresolved vector rows are conservative zero-silence rows. Four record command-result construction or declaration metadata and one records the pod-exec request payload. Arbitrary callee semantics cannot be proven statically, so visible vector use fails closed. These rows are tied to their enclosing removal paths, not independent migration candidates.

## Cross-cutting failure modes

- Marker absence does not distinguish a negative result, missing tool, permission denial, timeout, or transport failure.
- Combined stdout and stderr can mix attacker-controlled text with evidence markers.
- Most shell cleanup is not transactional. Failure before the cleanup branch can retain mounts, files, interfaces, or processes.
- Active probe infrastructure failure is correctly an error, not a passing control result.
- Deployment patch success can return true even when rollout waiting times out.
- Matrix fingerprints make semantic edits stale. Identifier-only drift cannot bypass the coverage test.
- Lexical adjudications are exact file, line, family, and text matches. Broad exemptions are not allowed.
