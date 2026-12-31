// Package runexec carries the closed executor seam and run-owned workload machinery.
package runexec

import (
	"context"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
)

const (
	LabelRunID       = "kimera.dev/run-id"
	LabelOperationID = "kimera.dev/operation-id"
	FieldManager     = "kimera-operator"
)

type TargetPrecondition struct {
	Namespace string
	Kind      string
	Name      string
	UID       string
}

type NamespacePrecondition struct {
	Name string
	UID  string
}

type OperationInput struct {
	RunUID      string
	RunName     string
	OperationID string
	Type        string
	Parameters  []apicommon.Parameter
	Namespaces  []NamespacePrecondition
	Targets     []TargetPrecondition
}

type PreparedOperation struct {
	Input  OperationInput
	Object client.Object
}

// ForeignObjectRef is the typed identity of a foreign object occupying a run-owned planned
// identity. OperationLabel carries the object's operation label as observed: it is untrusted
// and never keys evidence without the collision rules of the residual reserve. A foreign
// result without this reference is an executor contract violation and fails closed.
type ForeignObjectRef struct {
	Kind           string
	Namespace      string
	Name           string
	UID            string
	OperationLabel string
}

// Valid reports whether the reference carries object identity: kind, name and UID are
// required. Namespace may be empty because the seam can later describe cluster-scoped
// objects, and the operation label is optional and untrusted.
func (r *ForeignObjectRef) Valid() bool {
	return r != nil && r.Kind != "" && r.Name != "" && r.UID != ""
}

type Observation struct {
	Disposition   ObservationDisposition
	TargetUID     string
	Complete      bool
	Failed        bool
	Result        string
	ForeignObject *ForeignObjectRef
}

type ObservationDisposition int

const (
	ObservationAbsent ObservationDisposition = iota
	ObservationOwned
	ObservationForeign
)

type ExecutionResult struct {
	TargetUID string
	Result    string
}

type ReceiptFacts struct {
	OperationID string
	RunID       string
	TargetUID   string
	Digest      string
}

type CleanupResult struct {
	Absent        bool
	Foreign       bool
	ForeignObject *ForeignObjectRef
}

type Executor interface {
	Prepare(ctx context.Context, input OperationInput) (PreparedOperation, error)
	Observe(ctx context.Context, operation PreparedOperation, receipt ReceiptFacts) (Observation, error)
	Execute(ctx context.Context, operation PreparedOperation) (ExecutionResult, error)
	Cleanup(ctx context.Context, operation PreparedOperation, receipt ReceiptFacts) (CleanupResult, error)
}
