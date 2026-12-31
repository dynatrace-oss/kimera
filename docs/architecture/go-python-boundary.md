# Go and Python boundary

Status: the Go operator is experimental and unreleased.

## Decision

The Go operator owns reconciliation, admission, RBAC and cluster writes on the lifecycle run path.

The Python CLI owns exploit, assessment, LLM and Dynatrace enrichment. The Python CLI also writes
to the cluster in exploit and remediate modes.

## Packaging

The Python package is released to PyPI. README.md:40 records 0.4.6, checked on 2026-12-23.

A container image build is configured for the operator. `controller/.goreleaser.yaml` sets
`image_templates` to `ghcr.io/dynatrace-oss/kimera-controller` and sets `release: disable: true`.
README.md:44 records no verified published image.

The release workflow builds the install manifest from `controller/config`. Its build step
concatenates the CRD, admission, RBAC and manager manifests into `install.yaml`
(`.github/workflows/release-controller.yml:54-65`). Line 60 names the inputs, including
`crd/bases/*.yaml` and `admission/*.yaml`. Line 65 writes `done > "$assets/install.yaml"`. The `gh release create` call attaches `install.yaml` to the GitHub release (line 88).

## Directory map

Each row names a top-level directory. The directories are listed by `ls` below.

```bash executed
/bin/ls -1p controller/ src/kimera/ | grep -v '__pycache__'
```

### controller/

| Directory | Responsibility |
|---|---|
| `api/` | Typed API groups: `apicommon` (shared wire primitives), `evidence`, `remediation`, `validation`. |
| `apimatrix/` | Envtest validation matrix for the lifecycle API. |
| `approval/` | Verifies signed validation receipts (RFC 7515 compact JWS). Holds the `issuer/` subpackage. |
| `cmd/` | Binary entry points: `operator`, `harnessctl`, `apiref`, `opregistrygen`, `rbacgen`. |
| `config/` | Deployment manifests: `admission/`, `crd/`, `manager/`, `rbac/` and `samples/`. |
| `internal/` | Shared reconcilers and packages. The plan and run reconcilers, `runexec`, `egress`, `sandbox` and `rbacgen` live here. |
| `kindharness/` | State, process and cluster plumbing for the kind test harness, shared by `harnessctl`. |
| `operations/` | Typed-operation registry: the registry document, its validation, admission checks and `handlers/`. |
| `permdeny/` | Classifies permission denials. |
| `rbacmatrix/` | Envtest tests that enforce the RBAC matrix. |
| `recipe/` | Validates read-only assessment documents without running them. |
| `schemascan/` | Test code only. The directory holds `scan_test.go` and no non-test source. |
| `tmp/` | Working files (`agent-artifacts/`, `drafts/`). Not a source package. |

### src/kimera/

| Directory | Responsibility |
|---|---|
| `application/` | Configuration loading and environment profiles (`application/config/`). |
| `cli/` | Click commands, one module per command. |
| `config/` | Default YAML, environment mappings, profiles, exploit, technique and check definitions. |
| `container/` | Cluster-facing implementation: `core/` (`K8sClient`), `assessment/`, `environment/`, `integrations/` (Dynatrace, EPSS, Falco, KEV, Kubescape, Tetragon, Trivy), `mutation/` (writers), `remediations/` (LLM remediation generator), `validation/`. |
| `core/` | Technique engine, assessor, enumerator, LLM client (`llm.py`) and Dynatrace enrichment (`enrichment.py`). |
| `domain/` | Domain models, schemas and migrations. |
| `evidence_mcp/` | Evidence MCP server: protocol, projection and `manifest.json`. |
| `mcp/` | MCP server (`server.py`), tools and the run client. |
| `prompts/` | Jinja prompt templates and `dql_reference.yaml`. |

`src/kimera/__pycache__/` is generated and not listed.
