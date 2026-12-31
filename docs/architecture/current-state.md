# Current state of the Python tool

This page lists what the Python package does at commit `0c96d94`. Every row links to source. Counts come from the commands under each table.

## Commands

The `kimera` entry point is `src/kimera/exploit_k8s.py:16`. The root group is `src/kimera/cli/__init__.py:91`. It registers 22 commands, including the subcommands of the `enforce` and `technique` groups.

| Command | Source | Changes the cluster |
|---|---|---|
| `assess` | `cli/assess.py:68` | No |
| `exploit` | `cli/exploit.py:30` | Yes, in `vulnerable` and `demo` mode |
| `exploit-all` | `cli/exploit.py:118` | Yes, through `demonstrate()` |
| `vuln` | `cli/exploit.py:146` | Yes |
| `vuln-service` | `cli/exploit.py:190` | Yes |
| `secure` | `cli/secure.py:22` | Yes, through `make_secure` |
| `secure-service` | `cli/secure.py:49` | No, prints guidance |
| `verify` | `cli/secure.py:66` | No, reads pods |
| `rollback` | `cli/rollback.py:24` | Yes |
| `rollback-original` | `cli/rollback.py:45` | Yes |
| `revert` | `cli/manage.py:41` | Yes |
| `status` | `cli/manage.py:130` | No |
| `apply` | `cli/manage.py:164` | Yes |
| `validate-control` | `cli/validate.py:22` | Yes, creates probe pods |
| `complete-manual-recovery` | `cli/recovery.py:20` | Run record only |
| `generate` | `cli/generate.py:41` | Only with `--apply` |
| `enforce enable` | `cli/enforce.py:27` | No, checks and prints guidance |
| `enforce disable` | `cli/enforce.py:39` | No, prints guidance |
| `enforce status` | `cli/enforce.py:60` | No |
| `technique list` | `cli/technique.py:46` | No |
| `technique run` | `cli/technique.py:65` | Yes |
| `query` | `cli/query.py:54` | No |

Commands that change the cluster honor `--dry-run`. `exploit` and `technique run` also call a mutation guard before the first write (`cli/exploit.py:88`, `cli/technique.py:101`).

`assess` and `complete-manual-recovery` call into code that was not read in full. Their "No" and "Run record only" entries are inferred from the call sites.

## MCP tools

`src/kimera/mcp/server.py` declares 7 tools with `@mcp_server.tool()`.

| Tool | Source | Changes the cluster |
|---|---|---|
| `list_techniques` | `server.py:98` | No |
| `assess_target` | `server.py:115` | No |
| `enumerate_attack_surface` | `server.py:139` | No, not read in full |
| `attempt_technique` | `server.py:160` | Yes, only when `dry_run=False`. The default is `True`. |
| `validate_defense` | `server.py:222` | Yes, creates and deletes a probe pod (`container/validation/netpol_probe.py:43`) |
| `get_remediation` | `server.py:255` | No |
| `reload_techniques` | `server.py:272` | No |

## Techniques and exploits

- 40 technique files under `src/kimera/config/techniques/`, each with a registry entry.
- 9 families by ID prefix: R 10, C 6, L 5, DE 4, E 4, P 3, S 3, V 3, EX 2.
- The registry header names only six prefixes: R, C, E, L, P and V. DE, EX and S are missing from it.
- 6 exploit types in `src/kimera/config/exploits/registry.yaml`. Four share `DeploymentPatchExploit`: `privileged-containers`, `dangerous-capabilities`, `host-namespace-sharing` and `missing-resource-limits`. The other two are `missing-network-policies` and `rbac-abuse`.

## Write paths to the cluster

Every cluster write uses one of five primitives.

| Primitive | Reached from | Final call |
|---|---|---|
| Deployment patch | `exploit`, `vuln`, `vuln-service`, `generate --mode exploit` | `container/core/k8s_client.py:150` |
| `kubectl rollout undo` | `rollback` | `container/core/k8s_client.py:250` |
| Create | `apply` (NetworkPolicy), RBAC abuse (ServiceAccount, Role, RoleBinding), probe pods, environment lock ConfigMap | `core/k8s_resources.py:60`, `make_vulnerable/rbac_abuse.py:127`, `container/validation/netpol_probe.py:49`, `environment/lock_store.py:181` |
| Delete | `revert`, RBAC cleanup, probe pods, lock ConfigMap | `core/k8s_resources.py:183`, `make_vulnerable/rbac_abuse.py:255`, `environment/lock_store.py:271` |
| Pod exec | `technique run`, probe runner, scanner | `core/technique_engine.py:125`, `core/k8s_exec.py:27` |

The admission probe creates its pod with server-side `dry_run="All"`, so nothing persists (`container/validation/admission.py:93`).

These paths were not traced to the final call: the `rollback` operation path (`cli/rollback.py:95`), the `secure` patch chain (`cli/secure.py:40`) and the legacy journal delete (`make_vulnerable/legacy_mutations.py:51`).

## Helm chart

`deploy/helm/kimera/` holds chart `kimera` version `0.1.0`, app version `3.0.0`. It renders a Deployment and Service, a Job, a ServiceAccount, and a ClusterRole, ClusterRoleBinding, Role and RoleBinding. The Deployment runs in `server` mode. The Job defaults to `assess --json`.

## Provider adapters

Seven adapters reach systems outside the cluster:

- Dynatrace MCP gateway client: `container/integrations/dynatrace/mcp_client.py:74`
- Dynatrace Entities API client: `entities_client.py:179`
- Dynatrace evidence gateway: `evidence_gateway.py:115`
- Dynatrace enrichment provider: `enrichment.py:67`
- LLM client: `core/llm.py:44`. It calls the Anthropic Messages API. A `provider/model` name routes through LiteLLM.
- Falco event reader: `container/integrations/falco/reader.py:99`. It reads local files.
- Kubescape reader: `container/integrations/kubescape/reader.py:98`. It reads custom objects through the Kubernetes SDK.

## Reproduce the counts

```bash
find src/kimera/config/techniques -name '*-*.yaml' ! -name registry.yaml | wc -l
grep -cE '^  [a-z-]+:$' src/kimera/config/exploits/registry.yaml
grep -c 'mcp_server.tool()' src/kimera/mcp/server.py
```
