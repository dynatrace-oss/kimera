# Go engineering standard

Kimera controllers observe Kubernetes objects and report results through a
versioned API. Their behavior must survive duplicate requests, stale reads and
partial failure.

## Go code and logging

[Effective Go] sets the formatting and naming conventions. Source must be clean
under `gofmt` and `goimports`. Packages take names from their responsibility.
Following [Go Code Review Comments], functions take `ctx context.Context` first
when doing I/O. Callers pass that context through to the Kubernetes client.
Interfaces belong at the point of use. For example, `assessment.Reconciler`
accepts a `client.Reader` and a status writer instead of a manager.

Errors name the failed operation. Internal calls wrap the cause with `%w` so
callers can use `errors.Is`, `errors.As` or Kubernetes error predicates. The
[Uber Go Style Guide] assigns each error one owner: the caller that reports it.
A reconciler returns a retryable error without also logging it.

The application constructs a `*slog.Logger` and passes it into startup. The
assessment manager adapts its handler with `logr.FromSlogHandler`. Controller
code uses [log.FromContext(ctx)][controller-log] to retain the request fields.
A caller that invokes a logging reconciler directly supplies the same logger
with `log.IntoContext`. Object names belong in structured fields.

## API ownership and reconciliation

The [Kubernetes API conventions] separate desired state (`spec`) from observations
(`status`). Controllers write observations through the status subresource and
record the generation they inspected. A completed `ResourceAssessment` with no
workloads reports zero and empty findings. A `Denied` assessment omits both:
denial is not evidence that the namespace is empty.

A [reconcile request] identifies an object, not the event that caused it.
`assessment.Reconciler` rejects an out-of-scope key before I/O, rereads the
assessment, and treats a missing assessment as finished. A forbidden Deployment
list yields `Denied`. Other list errors and status write conflicts return an
error for retry. Replaying a terminal result for the same generation does not
list workloads or write status again.

[Kubebuilder's controller-gen] derives deep copies, CRDs and RBAC from types
and markers where generation is configured. For generated files, the change
belongs in the input. Regeneration with the pinned generator must reproduce
the submitted diff. Reviewers check schema defaults, required fields and
permission changes in that diff. The assessment API currently has handwritten
`DeepCopyObject` methods and a separate CRD schema. Both need review when a
field changes.

## Tests and checks

Table tests can inject a list error or write conflict and count client calls.
`TestSnapshot` checks that a failed attempt preserves the prior result and
that terminal replay leaves `resourceVersion` unchanged. Following [Google's Go best practices],
failures report the observed value and the expected value.

[Envtest] starts a local API server and etcd. Use the actual CRD to check
validation and status writes. Test RBAC denial with a restricted identity,
separate from fixture setup. A fake client's injected `Forbidden` tests the
error branch, not the Role. Envtest has no kubelet or built-in controllers.
It cannot establish pod readiness or prove garbage collection.

Asynchronous tests poll the API for the expected state under a deadline. Fixed
`time.Sleep` calls cannot establish that the controller finished. Each goroutine
has an owner that cancels it and waits for it to exit within a deadline before
tearing down its dependencies.

The `toolchain` line in `controller/go.mod` selects the exact Go release.
Its `bin` directory must be on `PATH`. From the repository root,
`make go-provision` fetches the pinned tools, module sources and envtest
binaries. Then `make go-check` runs offline: formatting, imports, vet,
static analysis, `go mod tidy -diff`, unit tests, race tests and envtest.
Missing inputs fail the check. The separate scheduled `make go-advisory`
uses the network and records the database timestamp and digest used by `govulncheck`.

## Review checklist

- Does the CRD accept every status the controller writes and reject invalid combinations?
- Under the controller's actual role, does denial remain distinct from an empty result?
- After a conflict or duplicate request, are both the stored result and the write count correct?
- Can a failed assertion or cancellation leave a worker using a stopped API server?
- Does regeneration reproduce only the intended changes to code, schema and permissions?

[Effective Go]: https://go.dev/doc/effective_go
[Go Code Review Comments]: https://go.dev/wiki/CodeReviewComments
[Uber Go Style Guide]: https://github.com/uber-go/guide/blob/master/style.md
[controller-log]: https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.19.0/pkg/log
[Kubernetes API conventions]:
  https://github.com/kubernetes/community/blob/main/contributors/devel/sig-architecture/api-conventions.md
[reconcile request]: https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.19.0/pkg/reconcile
[Kubebuilder's controller-gen]: https://book.kubebuilder.io/reference/controller-gen.html
[Google's Go best practices]: https://google.github.io/styleguide/go/best-practices
[Envtest]: https://book.kubebuilder.io/reference/envtest.html
