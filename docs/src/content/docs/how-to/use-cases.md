---
title: Use cases
description: Task entry points for authorized Kubernetes security validation with Kimera.
audience: Operators and security engineers choosing a validation workflow
prerequisites:
  - Authorization for the target cluster and namespace
  - Kimera installed or access to the repository for source-only examples
risk: Varies by workflow; each linked page states whether it is read-only, probe-based or mutating
expected_result: The reader reaches the task page matching the validation goal
cleanup: No cleanup applies to this index; each linked workflow names its own cleanup
---

## Read-only assessment

- [First assessment](/kimera/tutorials/first-assessment/): scan workload configuration and read the findings model.
- [CI with the Helm job](/kimera/how-to/ci-helm-job/): run a one-shot in-cluster assessment and collect JSON output.

## Defense validation

- [Admission controls](/kimera/how-to/admission-controls/): test whether admission policy rejects unsafe pod specifications through server-side dry-run.
- [Network segmentation](/kimera/how-to/network-segmentation/): declare topology, validate isolation and generate scoped NetworkPolicy remediation.
- [Defense validation](/kimera/explanation/defense-validation/): understand what each validator writes and how error verdicts are reported.

## Controlled lab validation

- [Authorized lab validation](/kimera/how-to/authorized-lab-validation/): run one explicitly scoped mutating technique only in an explicitly authorized lab.
- [Operations](/kimera/how-to/operations/): revert recorded changes and close or recover guarded runs.

## Evidence and remediation

- [Dynatrace enrichment](/kimera/how-to/dynatrace-enrichment/): use provider evidence in remediation prompts and direct DQL queries.
- [Remediation](/kimera/how-to/remediation/): generate, review, apply and roll back remediation resources.
- [Provider integrations](/kimera/reference/provider-integrations/): compare provider surfaces and their experimental status.

## Extension

- [Write a technique](/kimera/how-to/write-a-technique/): add a YAML-defined technique and regenerate the catalog.
- [Contribution Guide](/kimera/how-to/contribution-guide/): set up the development gates and documentation checks.
