package handlers

import (
	"k8s.io/client-go/kubernetes"

	"github.com/dynatrace-oss/kimera/controller/operations"
)

// Factory constructs the concrete handler for one immutable registry operation type.
type Factory struct {
	OperationType string
	New           func(kubernetes.Interface) operations.Handler
}

// Table is the explicit handler factory table. There is no init registration and no
// global mutable registry: every call returns a fresh slice, and production construction
// in the binding package validates exact correspondence with the embedded registry.
func Table() []Factory {
	return []Factory{
		{
			OperationType: "assess_namespace",
			New: func(client kubernetes.Interface) operations.Handler {
				return NewAssessNamespaceHandler(client)
			},
		},
		{
			OperationType: "permission_probe",
			New: func(client kubernetes.Interface) operations.Handler {
				return NewPermissionProbeHandler(client)
			},
		},
		{
			OperationType: "admission_dry_run",
			New: func(client kubernetes.Interface) operations.Handler {
				return NewAdmissionDryRunHandler(client)
			},
		},
		{
			OperationType: "limits_assessment",
			New: func(client kubernetes.Interface) operations.Handler {
				return NewLimitsAssessmentHandler(client)
			},
		},
		{
			OperationType: "host_namespace_assessment",
			New: func(client kubernetes.Interface) operations.Handler {
				return NewHostNamespaceAssessmentHandler(client)
			},
		},
	}
}
