# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Added leader election to the operator through the `kimera-controller-leader` Lease in `kimera-system`, released on shutdown, and the `--client-qps` and `--client-burst` flags (`KIMERA_CLIENT_QPS`, `KIMERA_CLIENT_BURST`) bounding the Kubernetes client rate Two operator replicas run with a PodDisruptionBudget, and leader election keeps one active.
- Added runtime-copied install manifests plus explicit `--drill-malformed-manifest` and `--drill-image-load-failure` drill options to `harnessctl create`
- Added the hermetic kind integration harness: `harnessctl` lifecycle with dedicated kubeconfig, digest-pinned kind and node images, per-node image digests, reaper, sweep and residue verification; operator install with credential closure; kind behavioral rows; the `auditcompare` audit-log comparator; `make test-kind-*` targets and the `Kind harness` workflow; a controller write inventory (`harnessctl inventory-writes`) and a measured audit settle wait (`harnessctl measure-settle`, reproducible from tracked evidence with `harnessctl verify-settle-pin`).
- Added [`controller/internal/simulate`](docs/architecture/simulate.md) to report the access a remediation plan needs, with sorted non-empty lists in its JSON response
- Added the `controller/approval/issuer` library to sign approval receipts with a bounded lifetime and in-process key revocation, documented in [approval issuer](docs/architecture/approval-issuer.md)
- Added the plan reconciler in `controller/internal/planreconcile` and the resume rules in `planresume`, documented in [operator reconcilers](docs/architecture/operator-reconcilers.md). The operator manager does not wire them yet
- Added the sandboxed runner Job profile in `controller/internal/sandbox`, egress destinations in `controller/internal/egress`, and the `kimera-probe/v1` request and response protocol with its executor, documented in [probe runner](docs/architecture/probe-runner.md)
- Added `tools/rollback-drill.sh` and the [rollback drill](docs/release/rollback-drill.md) to run the CLI baseline suite against the `rollback/pre-operator-release` tag
- Added the dual-run migration gate report in `tools/dualrun/gate.py` ([report](docs/release/migration-gate-report.md))
- Added the `release-controller` workflow, a goreleaser configuration and a controller changelog for `controller/vX.Y.Z` tags, with build provenance attestation and an [SBOM and provenance guide](docs/release/sbom-provenance.md)
- Added a `docs-check` CI job that requires every documentation code fence to be marked `executed` or `illustrative`
- Added the typed operation registry `controller/operations/registry.v1.json` with strict document parsing, frozen vocabularies and risk ordering for `assess_namespace`, `permission_probe` and `admission_dry_run`
- Added typed parameter decoding, safe-integer bounds, invocation and plan-step digest computation with RFC 8785 canonicalization in `controller/operations`
- Added the assertion engine and canonical operation-output builder in `controller/operations/assert` with typed legacy verdict and provider observation adapters
- Added the `OperationOutput` CRD as the bounded immutable execution-output channel with exactly four required spec fields and no status subresource
- Added machine-owned terminal fields `terminalCause`, `fixedCompletionOutcome` and `cleanupFailure` to `ValidationRun` status with root-scoped CEL transition ratcheting
- Added optional `observationWindow` to `ValidationRecipe` with CEL duration bounds and `observation_window` to the recipe document contract with canonical digest spelling
- Added the deterministic create-or-classify `OperationOutput` writer in `controller/operations/opoutwrite` with exact-match adoption and typed foreign classification
- Added semantic registry validation in `controller/operations/registry.go` enforcing all 35 document invariants including mutation-authority consistency, verb hard denials, cleanup cross-field rules and executable-registry-v1 runner, egress and preexisting-mutation rejections
- Added pure recipe and run-and-recipe validation in `controller/operations/admission.go` with closed static denial tokens, typed parameter decoding, budget lowering, operator ceilings and the 56-operation receipt reserve
- Added positional plan-step digest binding in `controller/internal/runplan` deriving controller access requirements from registry verbs and scanner rows from target-side owned object kinds
- Added the registry-driven residual scanner in `controller/internal/runexec` listing exactly the owned object kinds declared by bound plan entries
- Added the machine-owned terminal-fact write points, exact reason-to-cause mapping and write-once `cleanupFailure` composition in `controller/internal/runreconcile`
- Added the bounded upgrade migration backfilling terminal evidence from exact legacy condition forms with checked-in fixtures for all four recovery-passage shapes
- Added the `assess_namespace` and `permission_probe` operation handlers with exact fact independence, typed unavailable/error/indecisive classification and structured evidence references in `controller/operations/handlers`
- Added the `admission_dry_run` handler with the seven fixed admission case templates, SSAR preflight, attribution control and bracket reviews; the unsafe case is never sent after a rejected control
- Added the explicit handler factory table and closed production binding in `controller/operations/binding` with no init registration and no global mutable registry
- Added the operation executor adapter and closed production composition in `controller/internal/runexec` and `cmd/operator`; the intent-recorded recovery leg never re-executes
- Added the generated operation-registry ValidatingAdmissionPolicy and binding in `controller/config/admission` through `cmd/opregistrygen` with exact matrix-parity proof before any artifact write
- Added the `admission-probe-dry-run-exemption` match condition to the runner admission policy, exempting only controller-issued nonpersisting CREATE probes carrying the probe marker
- Added the deterministic Go metadata projection in `controller/operations/projection.go` and the generated frozen Python read-only mirror in `src/kimera/domain/operation_registry.py` with byte-exact cross-language equality
- Added the machine-readable migration coverage contract in `tests/audit/operation_registry_migration_decisions.json` with 235 rows audited against the execution migration matrix
- Added the exploit execution migration matrix and static drift audit in `tests/audit/`, classifying 157 legacy execution-surface rows by migration target with independent lexical agreement
- Added zero-silence unresolved rows for visible `command` or `args` vector assembly, ConfigMap data, and legacy Helm scanner or MCP embedded argv
- Added zero-silence rows for JSON Patch vector element and append paths, Python patch operations, declarative vector fields, positional constructors, and indirect probe construction
- Added the execution-surface threat analysis at `docs/security/execution-surface-threat-analysis.md` recording residual risk for each migration target
- Added the [migration sequence](docs/architecture/migration-sequence.md) fixing the vertical-slice conversion order, per-slice contract tests and the rollback procedure
- Added the [dual-run harness](tools/dualrun/) running the legacy-surface fixtures through legacy and Go paths with field-level difference reports
- Added frozen versioned CRD/API, CLI/MCP output and Dynatrace provider contract snapshots under `tests/dualrun/contracts/` with drift detection
- Added the [deprecation plan](docs/architecture/deprecation-plan.md) and [compatibility matrix](docs/architecture/compatibility-matrix.md) classifying contract versus removal behaviors
- Added the annotated rollback tag `rollback/pre-operator-release` marking v0.4.5 as the migration rollback point
- Added a task-oriented documentation hierarchy with page-level audience, prerequisite, risk, expected-result and cleanup metadata
- Added public documentation routers, `CITATION.cff`, issue forms and a pull request template
- Added the [lifecycle CRD APIs](docs/architecture/lifecycle-api.md) `ValidationRecipe`, `ValidationRun`, `ValidationApproval`, `ApprovalNonce` and `RemediationPlan` with generated deepcopy, structural schemas and CEL transition rules
- Added bounded inline evidence metadata to `EvidenceBundle`: content hashes, schema versions, provider references, retention and redaction status
- Added the `controller/approval` receipt verifier with strict RFC 7515 payload, timestamp grammar and trust-bundle parsing, key revocation and single-use nonce consumption
- Added [signed experiment approval documentation](docs/security/environment-guard-runbook.md#signed-experiment-approval) covering artifact issuance, key custody, rotation, revocation, expiry, failure classes, and replay residual
- Added the [CLI baseline regression suite](tests/baseline/) characterizing offline assess, generate, apply, revert and rollback behavior as migration evidence
- Added [Go engineering checks](docs/development/go-standards.md) with pinned toolchain verification, offline envtest assets and advisory vulnerability scanning
- Added [environment guard operator documentation](docs/security/environment-guard-runbook.md) for the approved `--environment-profile` contract, covering exact preflight, verified recovery, manual state loss, external drift, and cleanup-evidence limits
- Added [`recipe.Verify`](docs/architecture/recipe-contract.md) to compare a read-only assessment recipe and its concrete namespace plan against two expected digests offline
- Added [`ProviderBinding` and `EvidenceBundle`](docs/architecture/evidence-api.md) as namespaced passive evidence projections with bounded structural schemas and `/status`
- Added [`read_export`](docs/architecture/tetragon.md) to read local Tetragon JSON events with native process identity and explicit coverage gaps
- Added [`read_relevancy`](docs/architecture/kubescape.md) to distinguish Kubescape filtered workload matches from image findings and report learning coverage for observed files
- Added [`read_falco_events`](docs/architecture/falco.md) to read retained Falco alerts by Pod UID and event time and report gaps in file coverage
- Added [`assess_multi_provider`](docs/architecture/finding-evidence.md#compare-independently-collected-evidence) to compare saved image and provider observations with scoped coverage, validity and conflicting claims
- Added [`kimera-evidence-mcp`](docs/architecture/evidence-reader.md) to read redacted findings, evidence and workload context from one saved assessment without contacting a provider
- Added [`RemediationProposal`](docs/architecture/remediation-proposal.md) to compare provider advice for a workload revision and retain its evidence, conflicts, uncertainties and review plans
- Added [`assess_findings`](docs/architecture/finding-evidence.md) to explain Trivy image findings with matched container observations, supplied declarations, KEV membership and optional EPSS scores
- Added [`join_workload_findings`](docs/architecture/trivy-importer.md#join-observations-at-a-cutoff) to report registry digest matches and the latest observation time in each finding's scope at a specified cutoff
- Added [`enrich_kev`](docs/architecture/kev.md) in `kimera[kev]` and `kimera[all]` to check Trivy findings against a cached CISA catalog and retain its provenance
- Added [`enrich_epss`](docs/architecture/epss.md) for offline daily EPSS scores on Trivy findings, with dated provenance and comparisons within a model version
- Added [`import_trivy_report`](docs/architecture/trivy-importer.md) for offline Trivy 0.70.0 image and Kubernetes findings with database provenance and digest-based container matches
- Added `evaluate_exposure` to report Pod networking, Service selection and container security declarations, with `UNKNOWN` for missing evidence
- Added bounded Dynatrace evidence reads for vulnerability findings, Kubernetes events, problems, logs and trace spans
- Added `resolve_entity` to match container observations to Dynatrace entities and report ambiguous matches with their supporting records
- Added `ProviderRegistry` to report available, missing required and missing optional capabilities for an exact provider and environment
- Added `EvidenceGraph` and a PostgreSQL schema to associate provider observations with specific workload revisions and versioned evidence objects
- Added `kimera.domain.workload_identity.WorkloadIdentity` to record each container’s declared image, runtime image ID and observation time, with a registry digest only for pullable runtime references
- Added a versioned operation journal with run and operation identity, atomic writes and crash reconciliation, plus a [migration contract](docs/architecture/journal-migration.md) to ValidationRun receipts
- Added the [operator RBAC permission matrix](docs/architecture/permission-matrix.md) at `controller/config/rbac/permission-matrix.yaml` with generated ClusterRoles, namespace-scoped RoleBindings, runner ServiceAccounts and a regeneration diff in `tools/go-checks.sh`
- Added the `kimera-runner-admission` ValidatingAdmissionPolicy constraining controller-written and run-labeled Pods and Jobs to approved runner ServiceAccounts, digest-pinned images, both run labels and probe security defaults
- Added the `kimera-run-deletion` ValidatingAdmissionPolicy restricting controller deletion of Pods and Jobs to run-labeled objects
- Added the `controller/permdeny` permission-denial classifier translating apiserver forbidden responses into the `PermissionsVerified=False` blocked condition with reason `RBACDenied` and a bounded requeue
- Added the experimental `kimera-operator` ValidationRun reconciler with durable operation receipts, approval consumption, permission preflights, serial execution and verified cleanup
- Added ValidationRun reconciliation states and the production executor boundary to the lifecycle architecture documentation
- Added ValidationRun `suspend` gating suppressing forward side effects, including approval-nonce consumption and operation execution, while failure classification, deadline and cancellation still route through cleanup
- Added `TargetQuarantine`, `EmergencyControl` and `RunRecoveryRecord` cluster-scoped lifecycle APIs with generated schemas, admission policies, samples and RBAC rows
- Added ValidationRun cleanup finalization, deletion-driven cleanup routing and guarded finalizer removal
- Added exact target-lock leases and a width-bounded global mutation semaphore serializing mutation authority
- Added target quarantine after unproven cleanup, manual-recovery resume through T19 and the `CleanupFailed` outcome ceiling
- Added cluster-wide forward-mutation suspension through the configured `EmergencyControl` object
- Added Kubernetes API circuit breaking in the operator transport with fast-fail open state and bounded half-open probes
- Added guarded break-glass recovery through operator-created `RunRecoveryRecord` attestation, residual persistence, quarantine assurance and finalizer removal
- Added ApprovalNonce retention deletion through `--approval-nonce-retention` with UID-preconditioned deletes and malformed-expiry retention
- Added the [operator recovery runbook](docs/security/operator-recovery-runbook.md) covering deletion, manual recovery, break-glass, quarantine lift and uninstall posture

### Changed

- Changed the `rbacgen` and `opregistrygen` admission policy generators to spell out the server-defaulted `matchPolicy`, `namespaceSelector`, `objectSelector` and rule `scope`, so each applied policy equals its live object
- Changed `README.md` into a concise capability router with release status, compatibility limits, a verified quickstart and an authorized lab boundary
- Changed documentation navigation to tutorial, how-to, reference and explanation sections with redirects from previous routes
- Changed `ValidationRun` targets to the nested exact-target shape: `target.namespaces` keyed by name with up to 8 exact workload UIDs per namespace, so a workload outside a declared target namespace is unrepresentable
- Changed operation receipt digests to positional plan-step digests binding the ordinal, removing duplicate-content rejection while repeated byte-identical operations stay distinct plan steps
- Changed approval risk ordering to consume the frozen registry `riskorder` ordering instead of a local table; unknown risk tokens remain rejected closed
- Changed `ValidationRun` and `RunRecoveryRecord` status persistence to presence-aware merge patches with optimistic-lock conflict retry; full-object status replacement is absent from both writers
- Changed terminal-evidence fact assembly to read the machine-owned status fields instead of scanning condition reason text outside the bounded upgrade migration

### Removed

- Removed the hand-authored `deploy/crds/` evidence CRDs; generated `controller/config/crd/bases/` is the only CRD source

### Fixed

- Fixed operator watch streams ending at the breaker call timeout; a watch now gets the timeout only while waiting for response headers
- Fixed a clean checkout missing `scripts/gen_cli_mcp_reference.py`, which `.gitignore` excluded; the CLI and MCP reference test now runs in CI
- Fixed MCP tool descriptions in the output contract differing on Python 3.13, which strips docstring indentation; the contract now pins them with indentation removed
- Fixed `make go-provision` leaving module-cache gaps that made the offline Go checks fail with `module lookup disabled by GOPROXY=off`; it now runs `go mod download all`
- Fixed the simulation response encoding an empty namespace list as JSON `null` instead of `[]`
- Corrected container image, Kubernetes compatibility, PyPI package and planned operator claims across user documentation
- Corrected the admission-control guide: validation covers the combined admission chain rather than three separately tested controllers, and dry-run webhook invocation depends on webhook rules and `sideEffects` declarations
- Corrected the maximal ValidationRun status measurement in lifecycle documentation to the 104,228-byte envtest fixture
- Corrected the environment guard runbook key-loading example passing `password` as a keyword argument, which credential scanners flag as a password assignment; the example now passes it positionally
- Fixed the kind harness minting 300-second TokenRequests, which every supported minor rejects below 600 seconds
- Fixed the run-deletion activation canary failing on `run-deletion RBAC not visible`: the harness admin client now impersonates the controller identity through `system:masters`, since the controller holds no `batch/jobs` delete grant by design
- Fixed `TestAdmissionProbeExemptionPersistingDenied` building a Pod that the runner admission policy rejected on its labels before the image-digest rule; the fixture now carries the run and operation labels and an approved runner ServiceAccount
- Fixed the exemption rows expecting the image-digest denial, which the runner policy never reports for a Pod without run labels; the ledger now expects the run-label message the policy returns first
- Removed the `admission-run-deletion-activation` ledger entry and `runDeletionCause`: the impersonated delete is audited as the admin user, so the comparator cannot match it to the controller identity
- Fixed an unreadable journal state file being overwritten on the next save: it is now moved aside to `<name>.corrupt`
- Fixed a journal holding 1000 operations rejecting new cleanup intents: settled operations are now dropped first
- Fixed `kimera revert --dry-run` reconciling the journal, and an unreadable cluster aborting `kimera revert`: the operation is assumed applied and the rollback still runs
- Fixed run recovery deleting an object recreated under the same name: the delete now requires the journal UID

### Security

- Restricted finalizer removal and break-glass record creation to exact identities through ValidatingAdmissionPolicy
- Passed the host and port to the probe prelude `bash -c` TCP fallback as positional arguments, which closes a shell-injection splice.
- Restricted mutation resumption after cleanup failure behind durable exact-target quarantine
- Added optional signed experiment approval for guarded profiles, verifying compact Ed25519 artifacts before opening runs and rejecting replayed nonces
- Added `--approval` and `KIMERA_APPROVAL` for operator-controlled artifact selection; MCP tool arguments cannot select the artifact or trusted keys
- Restricted CLI persisted mutations to explicit `--environment-profile` admission, with guarded recovery through `kimera revert` and manual closure through `complete-manual-recovery`
- Fixed `--dry-run` still permitting mutation through `exploit`, `technique`, `rollback`, and `validate-control`; those paths now preview locally or skip object-writing probes
- Restricted CLI `assess` and MCP `assess_target` to one read-only assessment per request in a namespace with a valid Kubernetes name
- Restricted every CLI and MCP mutation path to the closed local admission policy, denying malformed or unknown operations before any cluster write
- Restricted the controller identity to matrix-declared permissions, with envtest proof at Kubernetes 1.35.0 and 1.30.3 that wildcard verbs, Secret list/watch, cluster-RBAC mutation, bind/escalate/impersonate, TokenRequest creation, node mutation and webhook/CRD mutation are denied
- Restricted experiment runner identities to per-class namespace-scoped permissions, with zero Kubernetes API access for the connectivity, boundary and measurement classes
- Restricted run-labeled workload authorship to the controller ServiceAccount, with a Pod-only exemption for `system:serviceaccount:kube-system:job-controller` and `system:kube-controller-manager` and Job template-label closure proven at Kubernetes 1.35.0 and 1.30.3
- Restricted production ValidationRun execution to an empty closed executor registry until typed operation handlers land
- Restricted cleanup to resources whose UID and resourceVersion match the values recorded at mutation time, refusing to delete a recreated object
- Restricted the operator informer cache to the operator namespace with missing-informer failure, matching the namespace-scoped generated RoleBinding
- Fixed approval receipts with fractional-second expiry reading back as consumption mismatches after nonce consumption; the nonce record now persists nanosecond-precision expiry
- Fixed executor permission failures entering retry windows without evidence; they now carry typed operation evidence, and evidence-less permission failures fail closed as contract violations
- Fixed cleanup-discovered foreign objects entering manual recovery without durable identity evidence; the foreign object reference is now persisted in representative residual receipts before the transition
- Fixed evidence-less executor permission failures at the initial prepare and execute boundaries entering retry paths; every executor boundary now enforces the typed-evidence contract
- Restricted permission operation evidence to operations naming a non-empty verb and resource; invalid evidence never produces the `RBACDenied` blocked condition and fails closed as a contract violation
- Fixed foreign-object references with empty kind, name or UID producing residual evidence; invalid references now fail closed as executor contract violations
- Fixed a transient status-write failure during cleanup-discovered foreign evidence silently discarding manual-recovery escalation; the original receipt advance, blocking condition and structural decision now commit in one atomic status write after idempotent residual synthesis
- Restricted ValidationRun preparation to 56 effective planned operations so 8 receipt slots remain for representative foreign-residual evidence
- Restricted ValidationRun outcome mutation after durable cleanup verification by freezing the pending outcome in that status write
- Restricted ValidationRun approval reconstruction to the typed `ApprovalNonce` consumption record, denying status-only consumption evidence as authority
- Restricted ValidationRun operation preparation so policy-denied or definitely invalid operation shapes fail terminally without retry
- Fixed ValidationRun cleanup retrying preparation forever in an absent target namespace; absence of the namespace is positive proof of object absence and verifies cleanup in place
- Fixed a deletion, deadline or cancellation arriving during post-cleanup verification trapping the run in `Cleaning` with proven residue; the post-cleanup structural-failure edge now takes precedence and funnels to `ManualRecoveryRequired`
- Fixed substituted or deleted journaled output evidence completing the run as `Succeeded`; concluded inconclusive evidence now weights failure-class in the frozen outcome without writing a terminal cause

## [0.4.6] - 2026-12-11

### Changed

- Bumped `anthropic` from 2.13.0 to 2.18.0
- Bumped `litellm` from 1.110.3 to 1.112.3 and raised the `litellm` extra cap to below 1.113.0

### Fixed

- Fixed the docs home page cutting off both sides of the logo; the hero now renders it at its own aspect ratio instead of Starlight's 400×400 crop
- Fixed KSPM queries returning no findings on Dynatrace 1.353 and later; they now filter on `dt.openpipeline.source == "built-in-security-events"` instead of the retired `default_securityevents_builtin` bucket

### Security

- Bumped the transitive `filelock` dependency from 4.2.9 to 4.3.3, which fixes the 30 advisories `pip-audit` reports against 4.2.9

## [0.4.5] - 2026-12-04

### Added

- Added a dark-themed Astro Starlight documentation site under `docs/`, built and published to GitHub Pages by `.github/workflows/docs.yml`
- Added `scripts/gen_technique_catalog.py`, which writes the README phase table and the docs technique catalog from `registry.yaml`; `--check` fails when either has drifted
- Added a dark overview diagram of the MCP tools, technique phases, safety controls and outcomes, as `overview.svg` with a PNG export for the README
- Added security pages for authorized use, the safety model, noise budget, outcomes, defense validation and remediation scope, each claim tied to its source line
- Added getting-started, guide, reference, troubleshooting and contribution pages; the MCP tools and CLI references cover every tool and command

### Changed

- Changed `README.md` to a short page that links to the docs site, with safety guarantees scoped to what the code enforces
- Changed the `pyproject.toml` `Documentation` URL to `https://dynatrace-oss.github.io/kimera/`

### Removed

- Removed `assets/architecture.html`, which described a Go server that does not exist
- Removed `src/kimera/container/README.md`, whose file layout was stale; the architecture reference page replaces it

### Fixed

- Fixed the README logo not rendering on PyPI, which does not resolve relative image paths; README images now use absolute URLs
- Fixed the README listing 22 techniques in one table and 40 elsewhere; the generated table lists all 40

## [0.4.4] - 2026-11-27

### Changed

- Bumped `pydantic` to 2.14.4
- Bumped `jsonpatch` to 1.48
- Bumped `anthropic` to 2.13.0
- Bumped `kubernetes` to 37.0.3
- Bumped `aiohttp` to 3.14.5
- Bumped `opentelemetry-api` to 1.45.2
- Bumped `litellm` to 1.110.3
- Bumped `filelock` to 4.2.9
- Bumped the container base image to `python:3.15-slim`

### Security

- Capped the `litellm` extra below 1.111.0

## [0.4.3] - 2026-11-06

### Security

- Removed the long-lived `PYPI_API_TOKEN` from PyPI uploads; uploads authenticate with GitHub OIDC trusted publishing

## [0.4.2] - 2026-10-22

### Fixed

- Fixed `mypy` failing under `kubernetes>=37.0.1`: the client now ships inline type hints, and
  every model field is typed `Optional`. Added `container/core/k8s_meta.meta_name()` for the
  common `metadata.name` access and null-guarded the rest; `tests.*` now disables `attr-defined`
  since kubernetes 37's typed API-client classes no longer resolve attribute mocks as `Any`

### Changed

- Bumped `kubernetes` from 36.0.3 to 37.0.1, `aiohttp` from 3.14.3 to 3.14.4

## [0.4.1] - 2026-10-12

### Added

- Added `scripts/release.sh X.Y.Z`, automating the release-cut steps in `RELEASING.md`: validates
  a clean tree, the `main` branch, a valid and increasing semver, and a non-empty `[Unreleased]`
  section, then rewrites `CHANGELOG.md`, bumps `pyproject.toml`, runs `uv lock`, and commits the
  release branch
- Added a tag-vs-version guard to `publish.yml`, failing the job if a pushed tag doesn't match
  `pyproject.toml`'s version
- Added a `github-release` job to `publish.yml`, creating a GitHub release from the pushed tag
  after the smoke test passes; a tag push previously published to PyPI without ever creating the
  matching GitHub release

### Fixed

- Fixed `kimera-mcp` failing to import under `mcp>=2.2.0,<3`; `mcp.server.fastmcp.FastMCP` is
  renamed to `mcp.server.mcpserver.MCPServer` in mcp 2.x
- Fixed Dynatrace MCP client import failing under `mcp>=2.2.0,<3`; `streamablehttp_client` is
  renamed to `streamable_http_client` in mcp 2.x

## [0.4.0] - 2026-09-17

First release published to PyPI: `pip install kimera`.

### Added

- Publish workflow (`.github/workflows/publish.yml`) building with `uv build` and uploading to
  TestPyPI or PyPI. Both jobs run in a reviewer-gated GitHub Environment that holds the upload
  token, and a post-publish job installs from the index and exercises the console scripts.
- `kimera --version`, previously absent.
- `kimera-mcp --help`, `-h` and `--version`. The entry point parsed `sys.argv` for `--http` by
  hand, so `--help` started a stdio server and blocked instead of printing usage.
- `py.typed`, so the strict-mypy-clean type information reaches consumers.
- PyPI classifiers, keywords, and Issues/Changelog/Documentation URLs.
- `NOTICE`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `RELEASING.md`.

### Changed

- **Breaking:** minimum Python lowered from 3.13 to 3.11. Every dependency already supported
  3.10+, and the suite passes on 3.11, 3.12 and 3.13, which CI now covers as a matrix.
- `kimera-mcp` entry point moved to `kimera.mcp:main`, which reports the missing extra instead of
  raising `ModuleNotFoundError` when `mcp-server` is not installed.
- sdist and wheel contents declared explicitly in `pyproject.toml` rather than inherited from
  hatchling defaults.
- `mcp[cli]` capped below 2.0. Version 2 removed `FastMCP`, which `mcp/server.py` still uses, so
  a fresh install of the `mcp-server` extra would otherwise ship a server that cannot import.
- `pydantic` capped below 3.0.

### Fixed

- Coverage collected nothing. `--cov=kimera` did not resolve against the editable install, so the
  reported percentage was empty; the run now measures 68% via `source_pkgs`.
- Apache licence header missing from `src/kimera/application/__init__.py`.

## [0.3.1] - 2026-09-07

### Changed

- README replaces the one-line disclaimer with a Security Warning & Responsible Use section: authorized-use scope, liability statement, and a private channel for reporting issues in Kimera itself.
- Dependency bumps: kubernetes 35→36, rich 14→15, litellm 1.95→1.99, click 8.4→8.5, and the Docker base image to python 3.14-slim.

### Security

- Optional-dependency install hints use `uv sync --extra <name>` instead of `uv pip install 'kimera[<extra>]'`. The bare name resolved against PyPI, where `kimera` is unpublished, so following the hint in a fresh environment would install whatever a squatter registered under that name.

## [0.3.0] - 2026-08-10

### Added

- `--non-interactive` and `--yes` on the root command. `--non-interactive` never prompts and assumes the safe answer at each site; `--yes` affirms destructive ones and takes effect only alongside it, so `--yes` on its own cannot turn `vuln` into a one-liner. `exploit --mode demo` previously read stdin directly and ended the run on EOF under ssh or CI.
- `exploit --json` writes a findings document — exploit type, namespace, source workload, probed paths and evidence — to stdout, with all other output on stderr so the result is parseable.
- `generate --from-findings <file> --scope targeted|namespace`. Targeted scope constrains only the workload the exploit ran from, permitting DNS, its declared dependencies and its declared external egress. Scope defaults to targeted with findings and namespace without. Each observed path is reported as DENY, KEEP or REVIEW before the set is written, and a deterministic pass corrects any emitted policy that permits a denied path or severs a declared one.
- `exploit --service <workload>` names the workload to exploit, overriding the profile's `exploit_mappings` entry. Without a profile the mapping is empty and every exploit refused to run; the target is still resolved deterministically, never inferred.
- `dns_resolve` probe type — resolves a list of names and reports which answer, reporting an explicit unknown state when no resolver tool exists. Emits no path record: a name resolving is not a connection.
- `network_topology.<workload>.allowed_egress_to` — declares the destinations outside the namespace a workload may reach, as a CIDR with an `except` list, ports and protocol. A post-processing pass guarantees every declared destination survives generation. Undeclared destinations stay denied.

### Fixed

- Configured timeouts take effect. `timeouts.rollout`, `timeouts.stream` and `timeouts.command` were declared in the config file and the env mappings but never read, so raising `timeouts.command` for a slow API server left a rollback still killed at 60 seconds. The unused `timeouts.operation` is removed.
- NetworkPolicy matching compares protocol, not only port number. A rule permitting 443/UDP was accepted as permitting a declared 443/TCP destination, so a gap went unreported while the flow was severed. An empty `to`/`from` list now means all destinations as the spec requires, a destination covered by several peers together is recognised rather than reported as a gap, a gap is closed with a rule for the missing ports only, and a generated policy name stays unique when truncated to 63 characters.
- `kimera exploit` exits non-zero when it refuses to run. An unknown exploit type or a missing service mapping was reported and then exited 0, so a script could not tell a refusal from a completed run.
- Security tests announce their position in the run: `Test 1:`, `Test 2:`, and so on. Every test printed the same `Test:` prefix, so a run of four read as one repeated step and any numbering a test carried in its own name was whatever the author happened to type.
- The unguard profile declares `unguard-ollama` ingress from `rag-service`. The RAG service reaches the model server on 11434, and with the destination undeclared a namespace-scope set severed that call while every other flow passed. Verified against the upstream chart at `dynatrace-oss/unguard` 0.23.0.
- `missing-network-policies` reports the services it did not probe. The lateral-movement target list was capped at 10 and truncated in silence, so a namespace with more services produced a path count that understated the attack surface — on a 16-service namespace it dropped three, including the one an app-mediated exploit reached. The cap is now 25 and names what it drops.
- `generate` exits non-zero when generation fails, and when `--scope targeted` is given without `--from-findings`. It reported the error and exited 0, so a script could not tell success from failure.
- A namespace the credential cannot read stops generation instead of yielding an empty context. A 401 or 403 while listing workloads was logged and returned nothing, and the emitted set then severed every workload the listing had missed.
- `validate-control --type network-policy` reports declared external egress the policy set denies. The reachability model was pod-to-pod only, so a set that severed a workload's external dependency scored zero gaps.
- `validate-control --type network-policy` also reports flows an egress rule declares that the destination's ingress denies. Only the opposite direction was checked. Reported, never auto-corrected — inferring an ingress rule would grant access nobody declared.
- `validate-control --type network-policy` no longer reports a pass ratio for connectivity tests it did not run. A probe pod that cannot be deployed is recorded as an ERROR naming the reason; it previously printed "2/2 passed" having verified nothing.
- Techniques report operations Kimera cannot perform as `NOT_ATTEMPTED`, not `BLOCKED`. `P1`, `P2`, `P3` and `DE3` declare `verb: create` for unimplemented resources — they created nothing and summarised as blocked, which reads as a working control to anyone checking detection coverage. `TechniqueResult` gained `not_attempted`.
- **Breaking (MCP):** `attempt_technique` honours `dry_run`. It previously executed and then labelled the result a dry run. `dry_run` defaults to `True`, so a client relying on the old behaviour must now pass `dry_run=False`.
- Subprocess commands time out after 60 seconds instead of hanging. An unreachable API server left `kubectl rollout undo` waiting forever with no diagnosis.
- `query` reports a refusal by an observability provider as a denial naming the gateway and the status (401 for a missing or expired token, 403 for a scope gap), and exits non-zero. The refusal ends the transport's reader task, so the pending request was only cancelled and the status surfaced during teardown — the operator saw a page of task-group and cancel-scope tracebacks rather than a token problem. Any other connection failure is now reported as an error the CLI handles, not a bare `CancelledError`.
- Targeted egress rules name the destination pod's port, not its Service port. Service traffic is translated before a policy is evaluated, so a rule naming the Service port permitted nothing and severed the dependency it was meant to keep.
- The banner prints to stderr. It was the first thing in `exploit --json` output, so the findings document could not be parsed.
- A DNS path is reported KEEP, not DENY. Every targeted set permits DNS, so the report contradicted the policy it described.
- `enforce status` and `enforce disable` no longer treat a 403 as absence. Both report the status as unknown and name the denied resource; `status` previously raised a traceback. A 404 still means not installed.

### Changed

- The pre-commit gate runs the project's own pinned `ruff` and `mypy` instead of pre-commit's mirrors, which had drifted to ruff 0.8.4 and mypy 1.14 against the 0.16 and 2.3 the project requires. CI reported a pass while `uv run mypy .` — the documented command — reported four type errors it never saw, and `uv run ruff format .` rewrote a file CI was content with. Those four errors are fixed, and mypy skips the untracked local scaffolding directories.
- **Breaking:** environment variables use the `KIMERA_` prefix instead of `K8S_EXPLOIT_`, matching the rename of the tool. `KIMERA_NAMESPACE`, `KIMERA_CONTEXT`, `KIMERA_KUBECONFIG`, `KIMERA_DRY_RUN`, `KIMERA_DEBUG`, `KIMERA_VERBOSE`, `KIMERA_TIMEOUT_ROLLOUT`, `KIMERA_TIMEOUT_STREAM`, `KIMERA_TIMEOUT_COMMAND`, `KIMERA_LOG_LEVEL`, `KIMERA_LOG_FILE`. The old names are no longer read.
- The package moved to a `src/` layout and its YAML configuration ships inside the package. An installed wheel previously could not find its own configuration — six modules located `config/` by counting parent directories, all resolving to the repository root. Set `KIMERA_CONFIG_DIR` to supply your own; it replaces the packaged directory wholesale.
- `-n <namespace>` loads `profiles/<namespace>.yaml` when that file exists, replacing a hardcoded special case for one namespace name. `-p` still overrides.
- `missing-network-policies` builds its discovered-target probes through the shared probe runner instead of hand-written shell, and probes services discovered from the API rather than a hardcoded list. Lateral movement reports port reachability rather than HTTP status — a NetworkPolicy is an L3/L4 control.
- `R8-permission-probe` declares the permissions it probes in its own YAML rather than in Python.
- `network_topology.<workload>.allowed_ingress_from` defaults to `None` rather than an empty list, so an entry declaring only egress no longer blocks that workload's ingress. An explicit empty list still blocks all ingress.

### Security

- Upgraded `cryptography` to 50.0.0, resolving GHSA-g6cj-pr64-35w5 (high).
- Added a Dependabot config for `uv`, GitHub Actions and Docker. Routine bumps are grouped weekly; security updates stay immediate.

## [0.2.0] - 2026-08-05

### Added

- `kimera query` — runs a query against an observability provider and reports the records; `--json` for evidence capture. Adds a `QueryProvider` protocol beside `EnrichmentProvider`, so a provider can support either alone. An empty result exits zero and says so, so absence is distinguishable from failure.
- `kimera technique list` / `kimera technique run` — CLI access to the technique registry, previously reachable only through the MCP server. `run` takes `--param key=value`; `--dry-run` prints the resolved probe script.
- `app_request` probe type — issues one HTTP request to a configured URL and reports the status with a bounded body excerpt. A process Kimera starts inside a container emits no client span, so only a request the application itself makes forms a topology edge.
- `L7-app-mediated-request` technique — reaches a backend through an application that forwards caller-supplied URLs rather than directly from the attacker's pod.
- Multi-provider LLM support for `kimera generate`. A single entry point (`kimera/core/llm.py`) replaces three duplicated Anthropic SDK call sites and selects a backend in a documented order: `KIMERA_LLM_PROVIDER` override, a `provider/model` prefix routed through litellm (`openai/`, `bedrock/`, `gemini/`, `ollama/`), `ANTHROPIC_API_KEY` via the Anthropic SDK, then the `claude` CLI using an existing Claude subscription with no API key. An override that cannot be honoured is an error rather than a silent fallback to a different model, so a run is always attributable to the model that was asked for. New `litellm` extra; `all` now composes the other extras instead of re-listing them.

### Fixed

- `kimera generate` exited with a raw traceback when no LLM backend was configured or when `ANTHROPIC_API_KEY` was rejected. Both now report actionable guidance, and a rejected key names the override needed to reach a Claude subscription instead.
- The subscription backend removes `ANTHROPIC_API_KEY` from the CLI subprocess environment. The `claude` CLI treats that variable as taking precedence over the signed-in session and refuses to use the subscription while it is set, so a stale key anywhere in the environment made the backend unusable.
- The `claude-cli` backend ran from the caller's working directory, so the CLI loaded that directory's project instructions and hooks and answered with them mixed in. It now runs from an empty directory.
- `kimera generate --enrich dynatrace` raised `TypeError: TargetedQueryStrategy() takes no arguments`. The `--model` flag has a non-empty default, so `model=` was forwarded to every strategy while only `llm-query` accepts it; `create_strategy` now drops arguments the chosen strategy does not take.
- Docstrings and error messages told users to install a `kimera[dt-mcp]` extra that does not exist. The extra is `kimera[mcp-server]`.
- The default model was hardcoded in three separate files and is now defined once.

- `kimera generate` now closes egress against the ingress rules it wrote. Egress selectors assumed a label shared across a namespace that subchart-managed pods do not carry, severing 22 of 50 declared flows in a measured set. The destination selector is copied from the destination policy's own `podSelector`, so no label is inferred, and each added rule is scoped to the declared port.
- `kimera validate-control --type network-policy` probed only from an unlabeled pod, so every check passed whenever a default-deny policy existed — including against a policy set that severed the database. A `policy-reachability` check now reports, as ERROR, each flow an ingress rule permits that the source's egress denies.
- `kimera generate --type missing-network-policies` enumerated only Deployments and StatefulSets, so CronJob-managed workloads got no policy while the generated `default-deny-all` denied them all traffic. CronJobs now enter the generation context and the prompt.
- The Smartscape topology query requested `getNodeField(id, "k8s.workload.name")`, which is null on every node, and scoped edges by display name, keeping 15 of 128 in a measured window. It now filters on `source_type`/`target_type == "SERVICE"`; `SmartscapeEdge` drops its workload fields, and `dql_reference.yaml` records that neither `k8s.workload.name` nor `k8s.cluster.name` resolves on SERVICE nodes.
- Cilium install guidance printed by `kimera enforce enable` omitted the EKS case: the plain `ipam.mode=kubernetes` install does not work alongside the AWS VPC CNI. Guidance now includes the `cni.chainingMode=aws-cni` variant and the pod-restart caveat, and targets Cilium 1.20.0.
- `kimera apply` reported `[SUCCESS] Applied 0/N resources` when every resource failed; partial and total failures now report at warning and error severity.
- HTTP probe false negatives and false "secure" verdicts: `curl`/`wget` absent from a target image made reachability probes report `UNREACHABLE` and made capability probes report `Protected: Cannot list secrets` — an affirmative secure result produced by a probe that never ran. HTTP probes now fall back `curl` → `wget` and report `UNKNOWN (no probe tool)` otherwise, via the shared `kimera_http_reachable` / `kimera_http_get` / `kimera_http_post` prelude helpers. All 15 HTTP probe sites migrated.
- Evidence markers matched by substring, so the success marker `REACHABLE` fired on the failure text `UNREACHABLE` — a demonstration reported lateral movement as proven while every probe had failed. Markers now match whole tokens only.
- Probe false negatives: `nc`/`nslookup` absent from a target image made port and DNS probes report `CLOSED` / `0 services discovered`, indistinguishable from a genuinely blocked port. Probes now fall back to `bash /dev/tcp` and `getent hosts`, and report `UNKNOWN (no probe tool)` when no method exists — never `CLOSED`. `validate-control` reports `ERROR` for an untestable check instead of `PASS`. All probe shell is emitted from a single prelude in `probe_runner.py`; no module or config file constructs probe commands inline.

## [0.1.0] - 2026-07-13

Versioning restarted at 0.1.0 for the open-source release. The `v1.0.0`, `v1.1.0` and `v2.0.0`
tags predate it and are retained as history.

### Added

- 5 exploit types: privileged containers, dangerous capabilities, host namespace sharing, missing resource limits, RBAC abuse
- YAML-driven exploit tests with `ProbeRunner` (7 typed probes: writable, path_exists, port_open, capability_check, count_check, file_content, socket_check)
- 25 MITRE ATT&CK-mapped attack techniques across 8 phases: reconnaissance, credential-access, privilege-escalation, lateral-movement, defense-evasion, persistence, execution, defense-validation
- S5, S6, S7 defense-tool version detection techniques (defense-validation phase)
  - S5: Cilium startup window — CVE-2023-27595 (no enforcement during eBPF reload)
  - S6: OPA Gatekeeper sync race — CVE-2021-43979 (stale state during policy evaluation)
  - S7: Kyverno SSRF and bypass — CVE-2024-48921 (PolicyException namespace bypass)
- `detect_tool_version` verb in `api_executor` for reading defense tool versions from DaemonSet/Deployment image tags
- `kimera validate-control` command with admission controller, network policy, and RBAC validation (server-side dry-run, never persists resources)
- `kimera generate` with LLM-based remediation and exploit patch generation (`--mode remediate` and `--mode exploit`)
- `kimera apply <file>` command for applying generated YAML to the cluster with `managed-by: kimera` labels
- Dynatrace MCP integration (`--use-dt-mcp`) for enriching LLM generation with live KSPM findings and Smartscape topology
- Three DT data strategies: `targeted`, `llm-query`, `davis` (via `--dt-strategy`)
- MCP server (`kimera-mcp`) exposing 7 pentest tools via the Model Context Protocol
- Operation journal (`.kimera-state.json`) and unified `kimera revert` command
- Unguard profile (`config/profiles/unguard.yaml`) with auto-detection via `-n unguard`
- NetworkPolicy enforcement detection (`kimera enforce enable/disable/status`) for Cilium
- `.env` auto-loading via `python-dotenv`
- Exploit registry (`config/exploits/registry.yaml`) with centralized MITRE ATT&CK mappings
- Helm chart and Dockerfile for cluster deployment (`deploy/`)
- Interactive architecture diagram (`assets/architecture.html`)

### Changed

- Renamed project from `k8s-exploit-toolkit` to `kimera`
- Migrated from Poetry to uv for dependency management
- Replaced Black formatter with Ruff format; replaced Sphinx reST docstrings with Google style
- Split monolithic `exploit_k8s.py` into `kimera/cli/` package
- Renamed `infrastructure/` to `integrations/dynatrace/` for clarity
- Replaced `python-decouple` with `python-dotenv`
- Replaced kube-router enforcement with Cilium CNI enforcement
- Config system uses merge order: `default.yaml` → profile → env vars → CLI flags
- Removed legacy plugin architecture, build files (`setup.py`, `setup.cfg`, `requirements.txt`), and unused profiles
- Removed `scripts/` from version control — development scaffolding referenced by no packaged code, test or workflow

### Fixed

- Admission validation test isolation: `_detect_admission_controllers` now uses the passed `K8sClient`'s pre-initialized API handles
- mypy errors across `registry.py`, `assessor.py`, `api_executor.py`, `deployment_patch.py`, `mcp/server.py`, `cli/exploit.py`, `cli/generate.py`, and test files
- Stale `kimera/cli.py` stub removed (conflicted with `kimera/cli/` package causing mypy duplicate-module error)
- Helm templates excluded from `check-yaml` pre-commit hook
- Upgraded `click` to 8.3.3+ (PYSEC-2026-2132) and `pip` to 26.1.2 (PYSEC-2026-196)

[Unreleased]: https://github.com/dynatrace-oss/kimera/compare/v0.4.6...HEAD
[0.4.6]: https://github.com/dynatrace-oss/kimera/compare/v0.4.5...v0.4.6
[0.4.5]: https://github.com/dynatrace-oss/kimera/compare/v0.4.4...v0.4.5
[0.4.4]: https://github.com/dynatrace-oss/kimera/compare/v0.4.3...v0.4.4
[0.4.3]: https://github.com/dynatrace-oss/kimera/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/dynatrace-oss/kimera/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/dynatrace-oss/kimera/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/dynatrace-oss/kimera/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/dynatrace-oss/kimera/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/dynatrace-oss/kimera/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/dynatrace-oss/kimera/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/dynatrace-oss/kimera/releases/tag/v0.1.0
