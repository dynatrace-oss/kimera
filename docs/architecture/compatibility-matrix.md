# Compatibility matrix

Skeleton status: structure fixed, rows populated as migration proceeds. Every row is one
TICKET fixture scenario or one retained surface. The expected end state is decided now, so a
migration that converges to the wrong end state fails review even when its tests pass.

Legend — end state: **match** (Go path must reproduce the legacy behavior field-for-field),
**diverge** (Go path must not reproduce the legacy behavior; divergence is the proof of
removal), **retained** (surface stays in Python, guarded by frozen contracts). Current status
for all rows: `unmigrated` — no Go implementation exists yet.

## Contract-class scenarios (expected end state: match)

| Scenario | Slice | What the legacy path does today |
| --- | --- | --- |
| assess-json | cli-read-surface | findings on stdout as JSON, banner on stderr |
| verify-insecure | cli-read-surface | verify reports the insecure state of the seeded cluster |
| verify-secure | cli-read-surface | verify reports the secured state |
| generate | remediation-flow | writes and previews validated remediation only |
| dry-run-generate-apply | remediation-flow | previews policy without writing to API or journal |
| dry-run-apply-file | remediation-flow | file application preview writes nothing |
| non-interactive-generate | remediation-flow | declines application by default without a TTY |
| generate-denied | remediation-flow | denied namespace fails before completion or file creation |
| enrich-none | dynatrace-enrichment | generation without enrichment |
| enrich-targeted | dynatrace-enrichment | targeted strategy context reaches the prompt |
| enrich-llm-query | dynatrace-enrichment | llm-query strategy context reaches the prompt |
| enrich-davis | dynatrace-enrichment | davis strategy context reaches the prompt |
| revert-preview | remediation-flow | revert preview deletes nothing |

## Removal-class scenarios (expected end state: diverge)

| Scenario | Slice | Unsafe legacy behavior being removed |
| --- | --- | --- |
| assess-denied | cli-read-surface | RBAC-denied scan misreports a clean empty scan |
| apply-generate-yes | remediation-flow | generated YAML applied by direct API writes from the CLI |
| apply-file | remediation-flow | file-based YAML applied by direct API writes from the CLI |
| revert-full | remediation-flow | revert performs delete mutations directly instead of operator-mediated recovery |
| rollback | mutation-exec-path | rollback spawns a `kubectl rollout undo` subprocess |
| rollback-dry-run | mutation-exec-path | preview variant of the direct-rollback surface; removed with it |
| exec-transport | mutation-exec-path | in-pod shell transport (`/bin/sh -c` over pod exec) exists and is reachable |

## Retained surfaces (expected end state: retained)

| Surface | Guard |
| --- | --- |
| cli-read-surface (assess, verify output contract) | frozen `cli/v1` contract: command-surface introspection plus golden captures |
| dynatrace-enrichment | frozen `dynatrace/v1` contract plus `tests/test_dynatrace_provider_contract.py` fixture replay |

## Slice-level view

| Slice | Disposition | Contract tests of record |
| --- | --- | --- |
| missing-resource-limits | migrate | dual-run comparison; baseline verify/assess tests; TICKET conformance; TICKET envtest |
| host-namespace-sharing | migrate | dual-run comparison; baseline assess test; TICKET conformance; TICKET envtest |
| missing-network-policies | migrate | dual-run comparison; baseline dry-run/apply tests; TICKET probe contracts; TICKET conformance |
| dangerous-capabilities | migrate | dual-run comparison; TICKET probe contracts; TICKET conformance; TICKET enumeration |
| privileged-containers | migrate | dual-run comparison; TICKET boundary-probe contracts; TICKET conformance; TICKET kind matrix |
| rbac-abuse | migrate | dual-run comparison; TICKET conformance; TICKET/005B RBAC negatives |
| remediation-flow | migrate | dual-run comparison; baseline generate/revert tests; TICKET compatibility tests; frozen cli-output contract |
| mutation-exec-path | migrate | dual-run comparison (divergence is the end state); baseline rollback/exec tests; TICKET drift check |
| mcp-mutation-surface | migrate | TICKET revision conformance; TICKET surface compatibility; cli-output command-surface check |
| cli-read-surface | retain | frozen cli-output contract; golden drift check; baseline assess/verify tests |
| dynatrace-enrichment | retain | frozen dynatrace-provider contract; fixture replay tests; baseline enrich tests |

Contract tests marked KIM-* are owned by those tickets and named here so every slice satisfies
the sequence rule; this matrix does not define them.
