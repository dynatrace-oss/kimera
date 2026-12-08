# Review a remediation proposal

`RemediationProposal` records a proposed configuration or dependency change for one workload revision and finding. Its status is always `NEEDS_REVIEW`.
The proposal keeps the expected benefit, reliability and performance impact, confidence, prerequisites, owner, expiry, rollback plan and verification plan.
Plan fields describe intended work. They do not execute it or record a verified fix.

`assessment_observation(report_bytes, index)` cites a `multi-provider-assessment:v1` observation by the SHA-256 of the original report bytes and its zero-based position.
The citation retains the cutoff, assertion, scope, validity, confidence, native reference and positions of opposing observations.
It omits raw read results. Native identifiers can still contain sensitive text.
The digest identifies bytes, not a trusted publisher. Comparing a citation with one rebuilt from the original bytes detects changes to the copy.

Each recommendation identifies its source, environment, source version, observation time, expiry, finding and proposed change.
Its `target` is an `EvidenceNode` that binds the observation's scoped target to the proposal's `WorkloadRevision`.
The finding reference identifies the issue across recommendations. `finding_subject` is the corresponding subject in the assessment.

Support requires a current proposal, current advice, a matching native fix reference and a current, complete, positive finding observation from the same provider and environment.
The target binding must cover the advice time, evidence time and review cutoff.
Future or expired records, conflicting observations, missing provenance and context alone cannot count as support. Expiry is exclusive.
Null confidence means unknown. Zero is a reported value. Neither proves a fix.

`review.supporting_recommendations` lists the recommendations that support the proposed change.
`review.advice[i].supporting_evidence` lists positions within recommendation `i`.
`review.conflicts` names pairs offering different desired states for the same setting or dependency, revision and finding. Both alternatives remain in the document.

The [provider extension schema](../../src/kimera/domain/schemas/remediation-provider-extension.json) defines native fix, Security Advisor, topology, problem, trace and entity references.
Each reference carries its provider, environment, kind and native ID. Context is separate from fix advice.

## Offline example

From the repository root, `uv run --offline --no-sync python -m doctest docs/architecture/remediation-proposal.md` checks two conflicting recommendations:

```pycon
>>> import json
>>> from pathlib import Path
>>> from kimera.domain.remediation_proposal import RemediationProposal, assessment_observation
>>> fixtures = Path("tests/fixtures/remediation_proposal")
>>> cases = json.loads((fixtures / "cases.json").read_bytes())
>>> report_bytes = (fixtures / cases["assessment"]).read_bytes()
>>> recommendations = []
>>> for key in cases["cases"]["conflicting"]:
...     advice = cases["recommendations"][key]
...     refs = [assessment_observation(report_bytes, i) for i in advice["evidence"]]
...     recommendations.append(advice | {"evidence": refs})
>>> proposal = RemediationProposal.model_validate(
...     cases["proposal"] | {"recommendations": recommendations}
... )
>>> proposal.status, proposal.review.conflicts, proposal.review.supporting_recommendations
('NEEDS_REVIEW', ((0, 1),), (0,))
>>> [(r.source, r.change.desired_state, r.evidence[0].index) for r in proposal.recommendations]
[('dynatrace', 'Version 3.2', 0), ('osv', 'Version 2.9 LTS', 1)]
>>> RemediationProposal.model_validate_json(proposal.model_dump_json()) == proposal
True

```
