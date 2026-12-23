# Documentation information architecture

| Field | Value |
|---|---|
| Audience | Documentation maintainers and contributors changing the docs tree |
| Prerequisites | Familiarity with Diataxis and the TICKET ticket |
| Risk level | None; this is an editorial planning artifact |
| Expected result | One agreed mapping from Tetragon-style sections to the pinned Astro Starlight scaffold |
| Cleanup | No runtime or cluster cleanup applies |

State: TICKET design baseline, checked against the integration tree on 2026-12-23.

## Decisions

1. The pinned Astro Starlight scaffold remains the documentation site. Astro 7.4.14 and `@astrojs/starlight` 0.43.2 are pinned in `docs/package.json` and `docs/package-lock.json`.
2. The site source uses the four Diataxis forms as top-level content directories: `tutorials/`, `how-to/`, `reference/`, and `explanation/` under `docs/src/content/docs/`.
3. Tetragon-style section names remain page titles. The sidebar groups those pages by task rather than by implementation language.
4. Conceptual guidance stays in `explanation/`. Generated or schema-derived API material stays in `reference/` or in generated static artifacts.
5. The existing deep dives under `docs/architecture/` and `docs/security/` stay in place. TICKET does not move or rewrite them. The docs build copies them read-only into ignored static output so site pages can link to them without using `blob/main` URLs for files absent from the public main branch.
6. Astro `redirects` entries preserve the published pre-restructure URLs where the old route had a single new owner.
7. Plain Markdown router files under `docs/tutorials/`, `docs/how-to/`, `docs/reference/`, and `docs/explanation/` satisfy the repository-docs public profile. They route GitHub readers into the site source and do not duplicate site prose.

## Tetragon-to-Diataxis mapping

| Tetragon-style section | Diataxis location | Page title |
|---|---|---|
| Overview | `explanation/overview.md` | Overview |
| Getting started | `tutorials/getting-started.md` | Getting started |
| Installation | `how-to/install.md` | Installation |
| Concepts | `explanation/concepts.md` plus supporting concept pages | Concepts |
| Validation recipe library | `reference/recipe-library.md`; technique rows generated in `reference/techniques.md` | Validation recipe library |
| Provider integrations | `reference/provider-integrations.md`; provider tasks in `how-to/` | Provider integrations |
| Use cases | `how-to/use-cases.md` plus task pages | Use cases |
| Remediation | `how-to/remediation.md` | Remediation |
| Operations | `how-to/operations.md` | Operations |
| Troubleshooting | `how-to/troubleshooting.md` | Troubleshooting |
| Threat model | `explanation/threat-model.md` | Threat model |
| Reference | `reference/index.md` plus generated and hand-maintained reference pages | Reference |
| Contribution guide | `how-to/contribution-guide.md` | Contribution guide |
| Resources | `reference/resources.md` | Resources |

## Site source tree

```text
docs/src/content/docs/
├── index.md
├── tutorials/
│   ├── getting-started.md
│   ├── lab-cluster.md
│   ├── connect-an-agent.md
│   └── first-assessment.md
├── how-to/
│   ├── install.md
│   ├── operations.md
│   ├── troubleshooting.md
│   ├── use-cases.md
│   ├── remediation.md
│   ├── authorized-lab-validation.md
│   ├── admission-controls.md
│   ├── network-segmentation.md
│   ├── ci-helm-job.md
│   ├── dynatrace-enrichment.md
│   ├── write-a-technique.md
│   └── contribution-guide.md
├── explanation/
│   ├── overview.md
│   ├── concepts.md
│   ├── technique-model.md
│   ├── safety-model.md
│   ├── noise-budget.md
│   ├── outcomes.md
│   ├── defense-validation.md
│   ├── remediation-scope.md
│   ├── environment-guard.md
│   ├── threat-model.md
│   ├── authorized-use.md
│   └── architecture.md
└── reference/
    ├── index.md
    ├── techniques.md
    ├── recipe-library.md
    ├── provider-integrations.md
    ├── cli.md
    ├── mcp-tools.md
    ├── configuration.md
    ├── helm.md
    ├── lifecycle-api.md
    ├── glossary.md
    └── resources.md
```

## Page metadata contract

Every Starlight page carries these required frontmatter fields:

- `audience`
- `prerequisites`
- `risk`
- `expected_result`
- `cleanup`

`docs/src/content.config.ts` extends the Starlight schema with those fields. The `PageTitle` override renders them under the page title. This makes missing metadata a build failure rather than a review-only rule.

Task pages use direct procedures. Concept pages explain invariants and trade-offs and do not use command sequences as their main structure. Reference pages identify whether they are generated, hand-maintained, or generated elsewhere and copied.

## Status vocabulary

| Status | Meaning |
|---|---|
| Shipped | Present in the published Python package or in a repository artifact with a usable execution surface. The docs name the surface. |
| Experimental | Present in this integration tree but unreleased, API-only, incompletely validated, or carrying a documented operational limitation. |
| Planned | Designed or required by the program but absent from this integration tree. Planned capabilities never appear in procedures as executable steps. |
| Deprecated | Present only for compatibility and scheduled for removal. No capability currently carries this label. |

The published Python package and the integration tree are different artifact states. PyPI `kimera` 0.4.6 was inspected on 2026-12-23 and does not contain the environment guard, evidence MCP server, evidence graph, or the new provider readers. The integration tree reports Python package version 0.4.5 in `pyproject.toml` plus unreleased changes. Documentation names this split wherever installation or capability status depends on it.

## Generated and deep-dive material

`docs/architecture/lifecycle-api-reference.md` is generated by `controller/cmd/apiref`; it is not hand-edited or copied into hand-written reference prose. During the docs build, `docs/scripts/sync-generated.mjs` copies it and the architecture/security deep dives into ignored paths under `docs/public/generated/`. Site pages link to those static copies. The source files remain the only editable copies.

## Redirect policy

Old routes redirect to the new owner when the mapping is unambiguous:

| Old route | New route |
|---|---|
| `/overview` | `/explanation/overview` |
| `/authorized-use` | `/explanation/authorized-use` |
| `/getting-started/lab-cluster` | `/tutorials/lab-cluster` |
| `/getting-started/connect-an-agent` | `/tutorials/connect-an-agent` |
| `/getting-started/first-assessment` | `/tutorials/first-assessment` |
| `/getting-started/install` | `/how-to/install` |
| `/getting-started/revert` | `/how-to/operations` |
| `/concepts/<name>` | `/explanation/<name>` |
| `/guides/<name>` | `/how-to/<name>` |
| `/troubleshooting` | `/how-to/troubleshooting` |
| `/contribution-guide` | `/how-to/contribution-guide` |
| `/reference/architecture` | `/explanation/architecture` |

## Link rules

- Site-internal links use the `/kimera/` base path produced by the static site.
- New absolute `blob/main` links are not used for integration-only files.
- Existing upstream files such as `LICENSE`, `CONTRIBUTING.md` and `SECURITY.md` may use absolute GitHub links because they exist on the public main branch.
- Official external documentation is linked for Kubernetes, kind, MCP, MITRE ATT&CK, CIS, Dynatrace and provider-native concepts. External product claims stay limited to what the linked official page states.

## Examples policy

Runnable examples stay near the code under `examples/` and `controller/config/samples/`. This track does not edit those files. Documentation distinguishes three states:

1. Runnable after substitution, such as `examples/basic_usage.py` with a real deployment name and authorized cluster.
2. Illustrative only, such as `examples/environment-profile.yaml` with synthetic identifiers.
3. API-only or non-executable, such as validation and remediation CR examples while no reconciler exists.

The evidence API examples are not presented as runnable operator workflows. `examples/evidence-api/evidencebundle.yaml` is also not valid against the current generated CRD schema because required fields are absent; repairing it belongs to the evidence API owning track, not this documentation track.
