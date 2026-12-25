package operations

import (
	"context"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

// The operation-SDK handler contract. Handlers consume decoded typed input and never import
// runexec; the operation adapter performs the single translation into the executor taxonomy.

// Invocation carries everything one operation instance needs: the immutable registry entry,
// decoded typed parameters, canonical target identity, invocation digest, run and operation
// identity, and pinned namespace/workload preconditions.
type Invocation struct {
	Entry            Entry
	Parameters       map[string]any
	Target           CanonicalTarget
	InvocationDigest string
	RunName          string
	RunUID           string
	OperationID      string
	Namespaces       []NamespaceIdentity
	Targets          []WorkloadIdentity
}

// Preparation is the handler prepare result. Object is nil for mutation-cost-zero operations
// and exactly one canonical server-dry-run-shaped primary object otherwise.
type Preparation struct {
	Object client.Object
}

// PreparedOperation binds the invocation to its prepared shape.
type PreparedOperation struct {
	Invocation Invocation
	Object     client.Object
}

// Execution is the synchronous measurement result. Facts are the typed measurement facts,
// including classified error facts for anticipated measurement failure. TargetUID is empty
// for nil-object operations.
type Execution struct {
	Facts     []FactInput
	TargetUID string
}

// ObservationDisposition is the handler primary-object observation vocabulary.
type ObservationDisposition int

const (
	// ObservationAbsent means the primary object is proven absent.
	ObservationAbsent ObservationDisposition = iota
	// ObservationOwned means the primary object matches the pinned identity.
	ObservationOwned
	// ObservationForeign means a foreign object occupies the primary identity.
	ObservationForeign
)

// Observation is the handler primary-object observation. It never carries measurement facts:
// track decision 12 requires synchronous measurement in Execute, so the stored output object
// is the only measurement-recovery channel.
type Observation struct {
	Disposition   ObservationDisposition
	TargetUID     string
	ForeignObject *ForeignObjectRef
}

// ForeignObjectRef is the typed identity of foreign object evidence in the SDK vocabulary.
type ForeignObjectRef struct {
	Kind           string
	Namespace      string
	Name           string
	UID            string
	OperationLabel string
}

// CleanupResult is the handler cleanup outcome. Handlers never delete when the receipt
// target UID is empty or differs from the observed object UID.
type CleanupResult struct {
	Absent        bool
	Foreign       bool
	ForeignObject *ForeignObjectRef
}

// Handler is the operation-SDK contract mirrored on the frozen lifecycle seam.
type Handler interface {
	Prepare(context.Context, Invocation) (Preparation, error)
	Observe(context.Context, PreparedOperation, ReceiptFacts) (Observation, error)
	Execute(context.Context, PreparedOperation) (Execution, error)
	Cleanup(context.Context, PreparedOperation, ReceiptFacts) (CleanupResult, error)
}

// ReceiptFacts carries the durable receipt identity an observe or cleanup leg receives.
type ReceiptFacts struct {
	RunID       string
	OperationID string
	TargetUID   string
	Digest      string
}
