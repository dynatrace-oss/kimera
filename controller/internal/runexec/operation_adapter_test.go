package runexec_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/operations"
	"github.com/dynatrace-oss/kimera/controller/operations/opoutwrite"
	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

const (
	adapterRunUID       = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	adapterOperationID  = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	adapterNamespaceUID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
)

func adapterEntry() operations.Entry {
	return operations.Entry{
		OperationType:  "fixture_measurement",
		OperationClass: "experiment",
		Target:         operations.TargetSpec{Kind: "namespace"},
		Risk:           "read_only",
		MutationCost:   0,
		CleanupCost:    0,
		TimeoutSeconds: 30,
		OutputLimit:    operations.OutputLimit{MaxBytes: 8192, MaxAssertions: 8, MaxEvidenceRefs: 32},
		Cleanup:        operations.CleanupSpec{Strategy: "none", Implementation: "none", Verifier: "not_required"},
		Network:        operations.NetworkSpec{Egress: "none"},
		Idempotency:    operations.IdempotencySpec{KeyFormat: "operation-invocation/v1", AmbiguousAttempt: "no_effect"},
		Observation:    operations.ObservationSpec{ObjectAdoption: "none", OwnedObjectKinds: []operations.OwnedObjectKind{}},
		Output: operations.OutputSpec{
			Facts:      []operations.FactSpec{{Key: "observed", Type: "boolean", Provenance: "derived"}},
			Assertions: []operations.AssertionSpec{},
		},
	}
}

type fakeHandler struct {
	prepareFn func(context.Context, operations.Invocation) (operations.Preparation, error)
	observeFn func(context.Context, operations.PreparedOperation, operations.ReceiptFacts) (operations.Observation, error)
	executeFn func(context.Context, operations.PreparedOperation) (operations.Execution, error)
	cleanupFn func(context.Context, operations.PreparedOperation, operations.ReceiptFacts) (operations.CleanupResult, error)
}

func (h *fakeHandler) Prepare(ctx context.Context, invocation operations.Invocation) (operations.Preparation, error) {
	if h.prepareFn != nil {
		return h.prepareFn(ctx, invocation)
	}
	return operations.Preparation{}, nil
}

func (h *fakeHandler) Observe(ctx context.Context, operation operations.PreparedOperation, facts operations.ReceiptFacts) (operations.Observation, error) {
	if h.observeFn != nil {
		return h.observeFn(ctx, operation, facts)
	}
	return operations.Observation{Disposition: operations.ObservationAbsent}, nil
}

func (h *fakeHandler) Execute(ctx context.Context, operation operations.PreparedOperation) (operations.Execution, error) {
	if h.executeFn != nil {
		return h.executeFn(ctx, operation)
	}
	return operations.Execution{Facts: []operations.FactInput{{Key: "observed", State: "observed", Value: true, Source: "derived", EvidenceRefs: []string{"probe:fixture"}}}}, nil
}

func (h *fakeHandler) Cleanup(ctx context.Context, operation operations.PreparedOperation, facts operations.ReceiptFacts) (operations.CleanupResult, error) {
	if h.cleanupFn != nil {
		return h.cleanupFn(ctx, operation, facts)
	}
	return operations.CleanupResult{Absent: true}, nil
}

func adapterScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := validationv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return scheme
}

func adapterInput() runexec.OperationInput {
	return runexec.OperationInput{
		RunUID:      adapterRunUID,
		RunName:     "run-fixture",
		OperationID: adapterOperationID,
		Type:        "fixture_measurement",
		Namespaces:  []runexec.NamespacePrecondition{{Name: "unguard", UID: adapterNamespaceUID}},
	}
}

func newAdapter(t *testing.T, handler operations.Handler, c client.Client) runexec.Executor {
	t.Helper()
	adapter, err := runexec.NewOperationAdapter(adapterEntry(), handler, c, "kimera-system")
	if err != nil {
		t.Fatal(err)
	}
	return adapter
}

func prepareAdapter(t *testing.T, adapter runexec.Executor) runexec.PreparedOperation {
	t.Helper()
	operation, err := adapter.Prepare(context.Background(), adapterInput())
	if err != nil {
		t.Fatal(err)
	}
	return operation
}

func adapterReceipt() runexec.ReceiptFacts {
	return runexec.ReceiptFacts{OperationID: adapterOperationID, RunID: adapterRunUID, Digest: strings.Repeat("d", 64)}
}

func TestAdapterRejectsMalformedInputBeforeAnyEffect(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*runexec.OperationInput)
	}{
		{name: "type mismatch", mutate: func(in *runexec.OperationInput) { in.Type = "other" }},
		{name: "empty run name", mutate: func(in *runexec.OperationInput) { in.RunName = "" }},
		{name: "run UID not lowercase UUID", mutate: func(in *runexec.OperationInput) { in.RunUID = "UPPERCASE-NOT-UUID" }},
		{name: "operation ID not lowercase UUID", mutate: func(in *runexec.OperationInput) { in.OperationID = "not-a-uuid" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fake.NewClientBuilder().WithScheme(adapterScheme(t)).Build()
			adapter := newAdapter(t, &fakeHandler{}, c)
			input := adapterInput()
			tc.mutate(&input)
			_, err := adapter.Prepare(context.Background(), input)
			var definite *runexec.DefiniteError
			if !errors.As(err, &definite) || definite.Reason != "operation-input-invalid" {
				t.Fatalf("prepare error %v, want definite operation-input-invalid", err)
			}
		})
	}
}

func TestAdapterExecuteWritesOutputAndReturnsHandle(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(adapterScheme(t)).Build()
	adapter := newAdapter(t, &fakeHandler{}, c)
	operation := prepareAdapter(t, adapter)
	result, err := adapter.Execute(context.Background(), operation)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(result.Result, "opout-sha256:") {
		t.Fatalf("result %q is not the output handle", result.Result)
	}
	if result.TargetUID != "" {
		t.Fatalf("nil-object operation carried target UID %q", result.TargetUID)
	}
	stored := &validationv1alpha1.OperationOutput{}
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: "kimera-system", Name: opoutwrite.Name(adapterOperationID)}, stored); err != nil {
		t.Fatalf("output object missing: %v", err)
	}
	sum := sha256.Sum256([]byte(stored.Spec.Output))
	if hex.EncodeToString(sum[:]) != stored.Spec.OutputDigest {
		t.Fatal("stored digest inconsistent with stored bytes")
	}
	if result.Result != "opout-sha256:"+stored.Spec.OutputDigest {
		t.Fatalf("handle %q does not match stored digest", result.Result)
	}
	if len(stored.OwnerReferences) != 1 || stored.OwnerReferences[0].Name != "run-fixture" || string(stored.OwnerReferences[0].UID) != adapterRunUID {
		t.Fatalf("owner reference %+v", stored.OwnerReferences)
	}
}

func TestAdapterObserveExactOutputYieldsOwnedComplete(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(adapterScheme(t)).Build()
	adapter := newAdapter(t, &fakeHandler{}, c)
	operation := prepareAdapter(t, adapter)
	if _, err := adapter.Execute(context.Background(), operation); err != nil {
		t.Fatal(err)
	}
	observation, err := adapter.Observe(context.Background(), operation, adapterReceipt())
	if err != nil {
		t.Fatal(err)
	}
	if observation.Disposition != runexec.ObservationOwned || !observation.Complete {
		t.Fatalf("observation %+v, want owned complete", observation)
	}
	if !strings.HasPrefix(observation.Result, "opout-sha256:") {
		t.Fatalf("observation result %q is not the output handle", observation.Result)
	}
}

func TestAdapterObserveAbsentOutputCarriesUnjournaled(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(adapterScheme(t)).Build()
	adapter := newAdapter(t, &fakeHandler{}, c)
	operation := prepareAdapter(t, adapter)
	_, err := adapter.Observe(context.Background(), operation, adapterReceipt())
	var unjournaled *operations.UnjournaledOutcomeError
	if !errors.As(err, &unjournaled) {
		t.Fatalf("absent output error %v does not carry the unjournaled token", err)
	}
	var definite *runexec.DefiniteError
	if !errors.As(err, &definite) || definite.Reason != "operation-output-unjournaled" {
		t.Fatalf("absent output error %v, want definite operation-output-unjournaled", err)
	}
	if runexec.ClassOf(err) != runexec.ErrorDefinite {
		t.Fatalf("absent output class %v, want definite", runexec.ClassOf(err))
	}
}

func TestAdapterObserveForeignMismatchYieldsForeignEvidence(t *testing.T) {
	foreign := &validationv1alpha1.OperationOutput{
		ObjectMeta: metav1.ObjectMeta{
			Name:      opoutwrite.Name(adapterOperationID),
			Namespace: "kimera-system",
			UID:       types.UID("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"),
		},
		Spec: validationv1alpha1.OperationOutputSpec{
			RunUID:       "ffffffff-ffff-4fff-8fff-ffffffffffff",
			OperationID:  adapterOperationID,
			OutputDigest: strings.Repeat("0", 64),
			Output:       "foreign",
		},
	}
	c := fake.NewClientBuilder().WithScheme(adapterScheme(t)).WithObjects(foreign).Build()
	adapter := newAdapter(t, &fakeHandler{}, c)
	operation := prepareAdapter(t, adapter)
	observation, err := adapter.Observe(context.Background(), operation, adapterReceipt())
	if err != nil {
		t.Fatal(err)
	}
	if observation.Disposition != runexec.ObservationForeign || observation.ForeignObject == nil || !observation.ForeignObject.Valid() {
		t.Fatalf("mismatched output observation %+v, want valid foreign evidence", observation)
	}
}

func TestAdapterObserveNeverReturnsAbsentForOutputChannel(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(adapterScheme(t)).Build()
	adapter := newAdapter(t, &fakeHandler{}, c)
	operation := prepareAdapter(t, adapter)
	observation, err := adapter.Observe(context.Background(), operation, adapterReceipt())
	if err == nil && observation.Disposition == runexec.ObservationAbsent {
		t.Fatal("adapter returned ObservationAbsent for an output-channel operation")
	}
}

func TestAdapterExecuteRejectsHandlerSuppliedUnjournaledReason(t *testing.T) {
	handler := &fakeHandler{
		executeFn: func(context.Context, operations.PreparedOperation) (operations.Execution, error) {
			return operations.Execution{}, &operations.DefiniteError{Reason: "operation-output-unjournaled", Err: errors.New("handler misuse")}
		},
	}
	c := fake.NewClientBuilder().WithScheme(adapterScheme(t)).Build()
	adapter := newAdapter(t, handler, c)
	operation := prepareAdapter(t, adapter)
	_, err := adapter.Execute(context.Background(), operation)
	if err == nil || !strings.Contains(err.Error(), "contract violation") {
		t.Fatalf("handler-supplied unjournaled reason error %v, want adapter contract violation", err)
	}
}

func TestAdapterUncarriedErrorIsMutatingUncertain(t *testing.T) {
	handler := &fakeHandler{
		executeFn: func(context.Context, operations.PreparedOperation) (operations.Execution, error) {
			return operations.Execution{}, errors.New("mystery failure")
		},
	}
	c := fake.NewClientBuilder().WithScheme(adapterScheme(t)).Build()
	adapter := newAdapter(t, handler, c)
	operation := prepareAdapter(t, adapter)
	_, err := adapter.Execute(context.Background(), operation)
	if runexec.ClassOf(err) != runexec.ErrorAmbiguous {
		t.Fatalf("uncarried error class %v, want ambiguous", runexec.ClassOf(err))
	}
}

func TestAdapterExecuteConflictAdoptsExactObject(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(adapterScheme(t)).Build()
	adapter := newAdapter(t, &fakeHandler{}, c)
	operation := prepareAdapter(t, adapter)
	first, err := adapter.Execute(context.Background(), operation)
	if err != nil {
		t.Fatal(err)
	}
	second, err := adapter.Execute(context.Background(), operation)
	if err != nil {
		t.Fatalf("idempotent re-execute of the same input failed to adopt: %v", err)
	}
	if first.Result != second.Result {
		t.Fatalf("adopted result %q differs from first %q", second.Result, first.Result)
	}
}

func TestAdapterCleanupNilObjectPerformsNoTargetWrite(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(adapterScheme(t)).Build()
	called := false
	handler := &fakeHandler{
		cleanupFn: func(context.Context, operations.PreparedOperation, operations.ReceiptFacts) (operations.CleanupResult, error) {
			called = true
			return operations.CleanupResult{Absent: true}, nil
		},
	}
	adapter := newAdapter(t, handler, c)
	operation := prepareAdapter(t, adapter)
	result, err := adapter.Cleanup(context.Background(), operation, adapterReceipt())
	if err != nil {
		t.Fatal(err)
	}
	if !result.Absent {
		t.Fatalf("nil-object cleanup %+v, want absent", result)
	}
	if called {
		t.Fatal("nil-object cleanup invoked the handler; v1 nil-object operations perform no target write")
	}
}

func TestAdapterPrepareShapeContract(t *testing.T) {
	handler := &fakeHandler{
		prepareFn: func(context.Context, operations.Invocation) (operations.Preparation, error) {
			object := &validationv1alpha1.OperationOutput{ObjectMeta: metav1.ObjectMeta{Name: "unexpected", Namespace: "unguard"}}
			return operations.Preparation{Object: object}, nil
		},
	}
	c := fake.NewClientBuilder().WithScheme(adapterScheme(t)).Build()
	adapter := newAdapter(t, handler, c)
	_, err := adapter.Prepare(context.Background(), adapterInput())
	var definite *runexec.DefiniteError
	if !errors.As(err, &definite) || definite.Reason != "operation-shape-invalid" {
		t.Fatalf("mutation-cost-zero prepare with object error %v, want definite operation-shape-invalid", err)
	}
}

func TestAdapterForeignTranslationRequiresValidReference(t *testing.T) {
	handler := &fakeHandler{
		executeFn: func(context.Context, operations.PreparedOperation) (operations.Execution, error) {
			return operations.Execution{}, &operations.ForeignError{Kind: "Pod", Name: "", UID: "", Err: errors.New("partial evidence")}
		},
	}
	c := fake.NewClientBuilder().WithScheme(adapterScheme(t)).Build()
	adapter := newAdapter(t, handler, c)
	operation := prepareAdapter(t, adapter)
	_, err := adapter.Execute(context.Background(), operation)
	if errors.Is(err, runexec.ErrForeignObject) {
		t.Fatalf("foreign error with invalid reference translated as foreign: %v", err)
	}
}

func TestAdapterPermissionEvidencePreserved(t *testing.T) {
	operation := permdeny.Operation{Verb: "list", Group: "apps", Resource: "deployments", Namespace: "unguard"}
	forbidden := apierrors.NewForbidden(schema.GroupResource{Group: "apps", Resource: "deployments"}, "x", errors.New("rbac denied"))
	handler := &fakeHandler{
		executeFn: func(context.Context, operations.PreparedOperation) (operations.Execution, error) {
			return operations.Execution{}, &operations.APIError{Operation: operation, Mutating: false, Err: forbidden}
		},
	}
	c := fake.NewClientBuilder().WithScheme(adapterScheme(t)).Build()
	adapter := newAdapter(t, handler, c)
	prepared := prepareAdapter(t, adapter)
	_, err := adapter.Execute(context.Background(), prepared)
	evidence, ok := runexec.PermissionOperationOf(err)
	if !ok || evidence != operation {
		t.Fatalf("permission evidence %+v/%v, want exact operation", evidence, ok)
	}
}

func TestAdapterInvocationCarriesIdentities(t *testing.T) {
	var seen operations.Invocation
	handler := &fakeHandler{
		prepareFn: func(_ context.Context, invocation operations.Invocation) (operations.Preparation, error) {
			seen = invocation
			return operations.Preparation{}, nil
		},
	}
	c := fake.NewClientBuilder().WithScheme(adapterScheme(t)).Build()
	adapter := newAdapter(t, handler, c)
	prepareAdapter(t, adapter)
	if seen.RunName != "run-fixture" || seen.RunUID != adapterRunUID || seen.OperationID != adapterOperationID {
		t.Fatalf("invocation identities %+v", seen)
	}
	if seen.InvocationDigest == "" || len(seen.InvocationDigest) != 64 {
		t.Fatalf("invocation digest %q missing or malformed", seen.InvocationDigest)
	}
	if seen.Target.Kind != "namespace" || seen.Target.UID != adapterNamespaceUID {
		t.Fatalf("canonical target %+v", seen.Target)
	}
}

func TestAdapterObserveVerifiesReceiptIdentity(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(adapterScheme(t)).Build()
	adapter := newAdapter(t, &fakeHandler{}, c)
	operation := prepareAdapter(t, adapter)
	if _, err := adapter.Execute(context.Background(), operation); err != nil {
		t.Fatal(err)
	}
	receipt := adapterReceipt()
	receipt.OperationID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	_, err := adapter.Observe(context.Background(), operation, receipt)
	var definite *runexec.DefiniteError
	if !errors.As(err, &definite) {
		t.Fatalf("receipt identity mismatch error %v, want definite", err)
	}
}

func objectProducingEntry() operations.Entry {
	entry := adapterEntry()
	entry.OperationType = "fixture_mutating"
	entry.MutationCost = 1
	entry.CleanupCost = 1
	entry.Risk = "moderate"
	entry.Cleanup = operations.CleanupSpec{Strategy: "delete_owned_objects", Implementation: "direct", Verifier: "absence_proof"}
	return entry
}

func newObjectAdapter(t *testing.T, handler operations.Handler, c client.Client) runexec.Executor {
	t.Helper()
	adapter, err := runexec.NewOperationAdapter(objectProducingEntry(), handler, c, "kimera-system")
	if err != nil {
		t.Fatal(err)
	}
	return adapter
}

func objectAdapterInput() runexec.OperationInput {
	input := adapterInput()
	input.Type = "fixture_mutating"
	return input
}

func preparedObject(t *testing.T, adapter runexec.Executor) runexec.PreparedOperation {
	t.Helper()
	operation, err := adapter.Prepare(context.Background(), objectAdapterInput())
	if err != nil {
		t.Fatal(err)
	}
	return operation
}

func primaryObjectFixture() client.Object {
	object := &validationv1alpha1.OperationOutput{}
	object.SetName("fixture-primary")
	object.SetNamespace("unguard")
	return object
}

func TestAdapterObjectProducingPrepareRequiresObject(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(adapterScheme(t)).Build()
	adapter := newObjectAdapter(t, &fakeHandler{}, c)
	_, err := adapter.Prepare(context.Background(), objectAdapterInput())
	var definite *runexec.DefiniteError
	if !errors.As(err, &definite) || definite.Reason != "operation-shape-invalid" {
		t.Fatalf("object-producing prepare without object error %v, want definite operation-shape-invalid", err)
	}
}

func objectHandler() *fakeHandler {
	return &fakeHandler{
		prepareFn: func(context.Context, operations.Invocation) (operations.Preparation, error) {
			return operations.Preparation{Object: primaryObjectFixture()}, nil
		},
	}
}

func TestAdapterObjectProducingForeignPrimaryPassesThrough(t *testing.T) {
	handler := objectHandler()
	handler.observeFn = func(context.Context, operations.PreparedOperation, operations.ReceiptFacts) (operations.Observation, error) {
		return operations.Observation{
			Disposition:   operations.ObservationForeign,
			ForeignObject: &operations.ForeignObjectRef{Kind: "Job", Namespace: "unguard", Name: "fixture-primary", UID: "uid-foreign"},
		}, nil
	}
	c := fake.NewClientBuilder().WithScheme(adapterScheme(t)).Build()
	adapter := newObjectAdapter(t, handler, c)
	operation := preparedObject(t, adapter)
	observation, err := adapter.Observe(context.Background(), operation, adapterReceipt())
	if err != nil {
		t.Fatal(err)
	}
	if observation.Disposition != runexec.ObservationForeign || observation.ForeignObject == nil || observation.ForeignObject.UID != "uid-foreign" {
		t.Fatalf("foreign primary observation %+v, want pass-through foreign evidence", observation)
	}
}

func TestAdapterObjectProducingAbsentOutputIsUnjournaled(t *testing.T) {
	handler := objectHandler()
	handler.observeFn = func(context.Context, operations.PreparedOperation, operations.ReceiptFacts) (operations.Observation, error) {
		return operations.Observation{Disposition: operations.ObservationAbsent}, nil
	}
	c := fake.NewClientBuilder().WithScheme(adapterScheme(t)).Build()
	adapter := newObjectAdapter(t, handler, c)
	operation := preparedObject(t, adapter)
	_, err := adapter.Observe(context.Background(), operation, adapterReceipt())
	var unjournaled *operations.UnjournaledOutcomeError
	if !errors.As(err, &unjournaled) {
		t.Fatalf("object-producing absent output error %v does not carry the unjournaled token", err)
	}
}

func TestAdapterObjectProducingExactOutputWithAbsentPrimaryIsOwned(t *testing.T) {
	handler := objectHandler()
	handler.observeFn = func(context.Context, operations.PreparedOperation, operations.ReceiptFacts) (operations.Observation, error) {
		return operations.Observation{Disposition: operations.ObservationAbsent}, nil
	}
	c := fake.NewClientBuilder().WithScheme(adapterScheme(t)).Build()
	adapter := newObjectAdapter(t, handler, c)
	operation := preparedObject(t, adapter)
	if _, err := adapter.Execute(context.Background(), operation); err != nil {
		t.Fatal(err)
	}
	observation, err := adapter.Observe(context.Background(), operation, adapterReceipt())
	if err != nil {
		t.Fatal(err)
	}
	if observation.Disposition != runexec.ObservationOwned || !observation.Complete || observation.TargetUID != "" {
		t.Fatalf("exact output with absent primary observation %+v, want owned complete with empty target UID", observation)
	}
	if !strings.HasPrefix(observation.Result, "opout-sha256:") {
		t.Fatalf("result %q is not the output handle", observation.Result)
	}
}

func TestAdapterObjectProducingCleanupDelegates(t *testing.T) {
	called := false
	handler := objectHandler()
	handler.cleanupFn = func(context.Context, operations.PreparedOperation, operations.ReceiptFacts) (operations.CleanupResult, error) {
		called = true
		return operations.CleanupResult{Foreign: true, ForeignObject: &operations.ForeignObjectRef{Kind: "Job", Namespace: "unguard", Name: "fixture-primary", UID: "uid-foreign"}}, nil
	}
	c := fake.NewClientBuilder().WithScheme(adapterScheme(t)).Build()
	adapter := newObjectAdapter(t, handler, c)
	operation := preparedObject(t, adapter)
	result, err := adapter.Cleanup(context.Background(), operation, adapterReceipt())
	if err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("object-producing cleanup did not delegate to the handler")
	}
	if !result.Foreign || result.ForeignObject == nil || result.ForeignObject.UID != "uid-foreign" {
		t.Fatalf("cleanup %+v, want foreign evidence pass-through", result)
	}
}

func TestAdapterExecuteRejectsFactlessHandlerOutput(t *testing.T) {
	handler := &fakeHandler{
		executeFn: func(context.Context, operations.PreparedOperation) (operations.Execution, error) {
			return operations.Execution{Facts: nil}, nil
		},
	}
	c := fake.NewClientBuilder().WithScheme(adapterScheme(t)).Build()
	adapter := newAdapter(t, handler, c)
	operation := prepareAdapter(t, adapter)
	_, err := adapter.Execute(context.Background(), operation)
	var definite *runexec.DefiniteError
	if !errors.As(err, &definite) || definite.Reason != "operation-output-invalid" {
		t.Fatalf("factless execution error %v, want definite operation-output-invalid", err)
	}
}

func TestAdapterExecuteOverflowIsOutputLimitExceeded(t *testing.T) {
	handler := &fakeHandler{
		executeFn: func(context.Context, operations.PreparedOperation) (operations.Execution, error) {
			return operations.Execution{}, &operations.DefiniteError{Reason: "output_limit_exceeded", Err: errors.New("facts exceed the entry output limit")}
		},
	}
	c := fake.NewClientBuilder().WithScheme(adapterScheme(t)).Build()
	adapter := newAdapter(t, handler, c)
	operation := prepareAdapter(t, adapter)
	_, err := adapter.Execute(context.Background(), operation)
	var definite *runexec.DefiniteError
	if !errors.As(err, &definite) || definite.Reason != "output_limit_exceeded" {
		t.Fatalf("overflow error %v, want definite output_limit_exceeded", err)
	}
}
