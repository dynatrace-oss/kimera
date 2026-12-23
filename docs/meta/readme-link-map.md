# README link map

| Field | Value |
|---|---|
| Audience | Documentation maintainers reviewing README navigation |
| Prerequisites | The TICKET information architecture |
| Risk level | None; this is an editorial mapping artifact |
| Expected result | Every README deep link has one canonical target, owner and status |
| Cleanup | No runtime or cluster cleanup applies |

State: checked against the README rewrite on 2026-12-23.

## Map

| README section | Link target | Owner | Status rule |
|---|---|---|---|
| Authorized-use warning | `/explanation/authorized-use/` | TICKET | Authorization boundary and cluster-changing entry points |
| Architecture diagram | `/explanation/architecture/` | TICKET | Shipped, experimental and planned component boundary |
| Installation | `/how-to/install/` | TICKET | Published package, source, container and Helm limits |
| Getting started | `/tutorials/getting-started/` | TICKET | Read-only first path; no unmeasured timing claim |
| Connect an agent | `/tutorials/connect-an-agent/` | TICKET | MCP stdio and HTTP authentication boundary |
| Authorized lab example | `/how-to/authorized-lab-validation/` | TICKET | Explicit target, approval, budget, rollback and cleanup verification |
| Extend | `/how-to/write-a-technique/` | TICKET | Technique authoring and catalog regeneration |
| Techniques | `/reference/techniques/` | Technique catalog generator | Generated rows; hand-edit forbidden |
| Documentation tutorials link | `/tutorials/getting-started/` | TICKET | New-user guided path |
| Documentation how-to link | `/how-to/use-cases/` | TICKET | Operator task router |
| Documentation reference link | `/reference/` | TICKET | Exact commands, schemas and terminology |
| Documentation explanation link | `/explanation/concepts/` | TICKET | Invariants and trade-offs |
| Threat model resource | `/explanation/threat-model/` | TICKET summary, TICKET deep dive | Summary links read-only generated deep dive |
| Recipe library resource | `/reference/recipe-library/` | TICKET | Executable, offline and API-only recipe distinction |
| Provider integrations resource | `/reference/provider-integrations/` | TICKET | Provider release state and evidence boundary |
| Lifecycle API resource | `/reference/lifecycle-api/` | TICKET summary, TICKET generated reference | Generated reference linked read-only |
| Examples resource | `/reference/examples/` | TICKET labels, feature tracks own the examples | Execution-state labels without editing owned examples |
| Glossary and external resources | `/reference/glossary/`; `/reference/resources/` | TICKET | Terminology and official external references |
| Contributing | `CONTRIBUTING.md`; `/how-to/contribution-guide/`; `CODE_OF_CONDUCT.md` | Repository maintainers; TICKET | Process links only; no invented sign-off rule |
| Security | `SECURITY.md`; `/explanation/safety-model/`; `/explanation/threat-model/` | Repository maintainers; TICKET; TICKET | Private reporting and residual-risk boundaries |
| License | `LICENSE`; `NOTICE` | Repository maintainers | License text and attribution |

## Rules

- README links use absolute documentation-site or GitHub URLs because PyPI does not resolve relative links.
- No README link targets an integration-only deep dive through `blob/main`; generated static copies carry those files.
- A link whose target describes experimental or planned behavior must land on a page that repeats that status before any procedure.
- The generated phase-table markers stay outside every link edit.
