# Changelog

All notable changes to the controller are recorded in this file.
The Python package keeps its own history in the root `CHANGELOG.md`.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Releases are tagged `controller/vX.Y.Z` and use [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- The `kimera-operator` binary in `cmd/operator`. It reconciles validation runs under admission policy and runs operations through an explicit handler table.
- Eleven CRDs in `config/crd/bases`, including `ValidationRecipe`, `ValidationRun`, `OperationOutput`, `ValidationApproval`, `ApprovalNonce`, `EmergencyControl`, `TargetQuarantine`, `RunRecoveryRecord`, `EvidenceBundle`, `ProviderBinding` and `RemediationPlan`.
- RBAC objects in `config/rbac` and six validating admission policies with bindings in `config/admission`.
- A typed operation registry with the operations `assess_namespace`, `permission_probe` and `admission_dry_run`.
- A kind integration harness, `harnessctl`, with behavioral tests for the operator install.
