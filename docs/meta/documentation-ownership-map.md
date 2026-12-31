# Documentation ownership map

| Field | Value |
|---|---|
| Audience | Documentation maintainers, reviewers and area owners |
| Prerequisites | The information architecture page and the repository planning structure |
| Risk level | None; this is an editorial ownership artifact |
| Expected result | Each documentation surface has one editing owner and one escalation path |
| Cleanup | No runtime or cluster cleanup applies |

State: baseline, checked on 2026-12-23.

## Ownership rules

- This area owns the README, the Starlight content tree, Starlight configuration, documentation metadata rendering, the glossary, the link map, this ownership map and public-repository documentation templates added under `.github/`.
- This area does not edit Python or Go product source, examples, `docs/architecture/`, `docs/security/` or `docs/development/`.
- A page that needs facts from another area links to that area's artifact or quotes only facts verified against source in this tree.
- Generated files are never hand-edited. The owning generator and command are named on the page that links to them.
- A relocation is a separate change by the owning area. This area records desired relocations here instead of moving files.

## Surface map

| Surface | Owner | Editing rule in this area |
|---|---|---|
| `README.md` | Documentation area | Rewrite within the required order and generated-region markers |
| `docs/src/content/docs/` | Documentation area | Restructure and maintain |
| `docs/src/components/`, `docs/src/content.config.ts`, `docs/astro.config.mjs` | Documentation area | Extend for page metadata and navigation |
| `docs/package.json`, `docs/package-lock.json`, `docs/scripts/` | Documentation area | Pin and maintain docs tooling |
| `docs/meta/` | Documentation area | Maintainer-facing architecture, link and ownership records |
| `docs/tutorials/`, `docs/how-to/`, `docs/reference/`, `docs/explanation/` at repository level | Documentation area | Thin repository-docs routers only |
| `docs/architecture/` | Owning design and implementation areas, including provider areas | Do not edit or move; link through generated static copies |
| `docs/security/` | Security owners, including later ones | Do not edit or move; link through generated static copies |
| `docs/development/` | Go and migration owners | Do not edit or move |
| `examples/` | Corresponding feature owners | Do not edit in this area; label execution state accurately |
| `controller/config/samples/` | API owner and validation/remediation owners | Do not edit in this area; label API-only execution state |
| `scripts/gen_technique_catalog.py` | Technique catalog owner | Do not edit; preserve its README and `reference/techniques.md` contract |
| `controller/cmd/apiref` output | API reference owner | Do not edit; copy read-only during docs build |
| `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `LICENSE`, `NOTICE` | Repository maintainers | Link, do not rewrite in this area |
| `.github/ISSUE_TEMPLATE/`, `.github/PULL_REQUEST_TEMPLATE.md` | This area for initial public-docs scaffolding; maintainers thereafter | Add missing documentation infrastructure only |
| `CITATION.cff` | This area for initial software citation metadata; maintainers thereafter | Add missing software citation metadata only |

## Relocation backlog

These relocations would improve the public tree but are outside this area because the files belong to other owners:

| File | Desired public location | Reason |
|---|---|---|
| `docs/security/threat-model.md` | `explanation/threat-model/` deep-dive attachment or a Starlight explanation page owned by the security owners | The threat model is explanation material, not hidden security operations text |
| `docs/security/environment-guard-runbook.md` | `how-to/operations/` deep-dive attachment or a security-owner-maintained runbook section | Operators need it from the operations path |
| `docs/architecture/lifecycle-api-reference.md` | `reference/lifecycle-api/generated/` once a stable generated-reference pipeline exists | Generated API reference belongs in reference, separate from conceptual guidance |
| `docs/architecture/lifecycle-api.md` | `explanation/architecture/` supporting material | Lifecycle API invariants are explanation material |
| `docs/development/go-standards.md` | `how-to/contribution-guide/` supporting material | Contributors need it from the contribution path |

Until an owning area moves them, the docs build exposes read-only static copies under `/kimera/generated/` and the ownership mapping above remains authoritative.

## Known cross-owner defects visible to documentation

| Defect | Evidence | Owning surface |
|---|---|---|
| `examples/evidence-api/evidencebundle.yaml` does not validate against the current CRD schema | `spec` lacks required `hashes`, `providerRefs`, `redaction`, `retention` and `schemaVersions` when checked with `jsonschema` against `controller/config/crd/bases/evidence.kimera.dev_evidencebundles.yaml` | Evidence API examples |
| `examples/README.md` still claims Python 3.13+ and `pip install -e .` while `pyproject.toml` requires Python 3.11+ and the project standard uses `uv` | `examples/README.md`; `pyproject.toml` | Examples documentation |
| The Helm chart uses `appVersion: "3.0.0"` while the integration tree Python package is `0.4.5`, and no image-publish workflow exists | `deploy/helm/kimera/Chart.yaml`; `pyproject.toml`; `.github/workflows/` | Helm chart/release ownership |
| The published PyPI 0.4.6 wheel lacks the environment guard, evidence MCP server, evidence graph and new provider readers present in this integration tree | Wheel inspection of `kimera-0.4.6-py3-none-any.whl` on 2026-12-23 | Release ownership |
| `S6` records `fixed_version: "3.6.0"` even though the CVE-2021-43979 description covers Gatekeeper through 3.7.0 and the vendor disputes the CVE; `TOOL_PATCHED` is therefore not mitigation evidence | `src/kimera/config/techniques/S6-gatekeeper-sync-race.yaml`; NVD CVE-2021-43979 | Technique registry owner |
| `enabled: false` hides a technique from listings but does not prevent direct execution by ID | `src/kimera/core/technique_registry.py` and `src/kimera/core/technique_engine.py`; verified on 2026-12-23 | Technique engine owner |
| MCP `validate_defense` accepts an unknown `control_type`, returns no reports and still computes `all_secure: true` | `src/kimera/container/validation/engine.py` returns `[]`; `src/kimera/mcp/tools/validation.py` computes `total_failed == 0` | MCP validation owner |
| The unguarded network-policy probe deletes and replaces a pre-existing pod named `kimera-netpol-probe` | `src/kimera/container/validation/netpol_probe.py` handles HTTP 409 by deleting that name | Network validation owner |
| Technique parameters are plain-text substituted into shell probes without validation or quoting | `src/kimera/core/technique_engine.py`; `SECURITY.md` includes attacker-controlled input execution in scope | Technique engine and security owners |

Documentation must not hide these defects. It may label the affected surface experimental, illustrative or unverified, but it must not present it as a working released path.
