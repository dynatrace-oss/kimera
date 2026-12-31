# Simulate package

Status: experimental and unreleased.

Checked against `controller/internal/simulate` on 2026-12-31.

The package `controller/internal/simulate` reports what a bound operation plan would do before
anyone approves it. It is pure. It reads no clock, performs no I/O and makes no cluster call.

## Inputs

The entry point is `Simulate` in `simulate.go`:

```go
func Simulate(bound []runplan.BoundInvocation, targetNamespaces []string, operatorNamespace string) (Response, error)
```

- `bound` is the bound plan, one `runplan.BoundInvocation` per step. The package reads each
  step's `Entry` and `CanonicalTarget`. The plan digest covers the whole plan.
- `targetNamespaces` lists the namespaces the plan targets. The package sorts and deduplicates
  them into `Namespaces`.
- `operatorNamespace` passes through to `runplan.DeriveAccessRequirements`.

From each `operations.Entry` the package reads `OperationType`, `MutationCost`, `TimeoutSeconds`,
`SideEffects`, `Cleanup.Strategy`, `Risk`, `Output.Facts` and `Verbs`.

## Response

`Response` is defined in `response.go`. Each field has a JSON key:

- `Verbs` (`verbs`): `[]operations.VerbRow`, one row per API group, resource, subresource and scope.
- `Targets` (`targets`): the distinct `operations.CanonicalTarget` values.
- `Namespaces` (`namespaces`): the sorted, unique target namespaces.
- `ObjectCount` (`object_count`): the number of steps that create run-owned objects.
- `MutationCount` (`mutation_count`): the sum of `MutationCost`.
- `RequiredPrivileges` (`required_privileges`): `[]runplan.AccessRow`.
- `ProviderQueries` (`provider_queries`): strings of the form `OperationType: fact key`.
- `DurationSeconds` (`duration_seconds`): the sum of `TimeoutSeconds`.
- `CleanupMethods` (`cleanup_methods`): the distinct cleanup strategies.
- `IrreversibleEffects` (`irreversible_effects`): strings of the form `OperationType: effect`.
- `PlanDigest` (`plan_digest`): the digest from `runplan.RenderedPlanDigest`.

`Canonical` encodes the response with `encoding/json`. The struct fixes the field order, and
`Simulate` sorts every list, so the same plan yields the same bytes.

## Simulation rules

- An empty plan returns an error. The error text is `simulate plan: plan has no steps`.
- A digest failure returns an error wrapped with the prefix `simulate plan:`.
- `MutationCount` sums `MutationCost` over all steps.
- `DurationSeconds` sums `TimeoutSeconds` over all steps.
- `ObjectCount` counts each step whose `SideEffects` contains `SideEffectRunOwnedObjectCreate`.
- `CleanupMethods` lists each cleanup strategy except `CleanupNone`.
- A step is irreversible when its cleanup strategy is `CleanupManualRecovery` or its `Risk` is
  `destructive`. Each entry in `SideEffects` becomes one line. When `SideEffects` is empty, the
  `Risk` value becomes the line.
- `ProviderQueries` lists each fact whose provenance is `provider_bundle`.
- Verb rows with the same API group, resource, subresource and scope merge into one row. Their
  verbs are sorted and deduplicated. The rows are sorted by the same four keys.
- `Targets` sorts by kind, namespace, workload kind, name, UID and namespace UID.
- `RequiredPrivileges` comes from `runplan.DeriveAccessRequirements`. The call receives the
  namespaces, `operatorNamespace`, and a flag that is true when `MutationCount` is above zero.

## Refusals and limits

- The package refuses an empty plan and a digest failure. It returns no partial response.
- The package cannot see live cluster state. It has no client and runs no query.
- `RequiredPrivileges` lists what the plan needs. It does not check that the caller holds them.
- Irreversible effects come only from the registry metadata in each `Entry`. An effect that the
  metadata does not declare is not reported.
- `DurationSeconds` is a sum of timeouts. The package does not model parallel steps.
- The mutating flag sent to `DeriveAccessRequirements` follows `MutationCount`, not `ObjectCount`.

## Tests

`simulate_test.go` holds six tests:

- `TestSimulateListsExactVerbsAndNamespaces`
- `TestSimulateMutationAndObjectCounts`
- `TestSimulateRequiredPrivilegesMatchDeriveAccessRequirements`
- `TestSimulateIsDeterministic`
- `TestSimulateReportsIrreversibleEffects`
- `TestSimulateRejectsEmptyPlan`

Run them from `controller` with `go test ./internal/simulate/`. The tests load the embedded
registry, so they use real operation entries rather than fixtures.
