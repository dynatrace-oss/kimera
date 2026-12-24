// Package permdeny carries the permission-denial classifier of rbac-design-decisions.md B5:
// it translates a Kubernetes forbidden response into the explicit blocked-condition contract —
// condition type PermissionsVerified, reason RBACDenied, a static message naming the verb,
// resource and scope, and a bounded long requeue rather than a hot retry. TICKET wires it
// into the reconciler state machine and must not duplicate the classification or backoff
// policy (reconciler-design-decisions.md R9). The package is a pure library: no network, no
// clients, no logging.
//
// The classifier never parses server message text: the caller supplies the operation it
// attempted, because extraction from unstructured server messages is unreliable by design.
package permdeny

import (
	"fmt"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// Condition type and reason vocabulary of the blocked contract. TICKET writes these into
// the ValidationRun status conditions when a classify result is blocked.
const (
	ConditionType = "PermissionsVerified"
	Reason        = "RBACDenied"

	// DefaultRequeueAfter is the bounded long requeue for a blocked operation: long enough
	// that a missing permission never produces a retry storm, bounded enough that a restored
	// permission is picked up without operator intervention.
	DefaultRequeueAfter = 5 * time.Minute
)

// Operation is the API operation the caller attempted, in the caller's own words. Verb and
// Resource use the Kubernetes RBAC vocabulary; an empty Namespace means a cluster-scoped
// operation.
type Operation struct {
	Verb      string
	Group     string
	Resource  string
	Namespace string
	Name      string
}

// Decision is the classification result. Blocked is true only for a genuine apiserver
// authorization denial; every other error (including admission-shaped 422s, conflicts and
// not-founds) is not blocked and leaves requeueing to the reconciler's normal error backoff.
type Decision struct {
	Blocked       bool
	ConditionType string
	Reason        string
	Message       string
	RequeueAfter  time.Duration
}

// ValidOperation reports whether operation evidence names the attempted operation. Verb and
// resource are the minimum identity: evidence missing either cannot name what was denied and
// is treated as absent.
func ValidOperation(op Operation) bool {
	return op.Verb != "" && op.Resource != ""
}

// Classify translates err into the blocked decision. Only a forbidden response — including
// one wrapped with %w anywhere in the chain — carrying valid operation evidence is blocked;
// authorization denials are configuration defects, not transient failures. Invalid evidence
// never produces operator-facing blocked evidence.
func Classify(err error, op Operation) Decision {
	if err == nil || !apierrors.IsForbidden(err) || !ValidOperation(op) {
		return Decision{}
	}
	return Decision{
		Blocked:       true,
		ConditionType: ConditionType,
		Reason:        Reason,
		Message:       message(op),
		RequeueAfter:  DefaultRequeueAfter,
	}
}

// message renders the static operator-facing sentence. It carries only caller-supplied
// operation fields, never server text, so the condition cannot echo service-account names
// or user content into the status.
func message(op Operation) string {
	resource := op.Resource
	if op.Group != "" {
		resource += "." + op.Group
	}
	if op.Namespace == "" {
		return fmt.Sprintf("Permission denied: verb %q on cluster-scoped resource %q is outside the approved permission matrix.", op.Verb, resource)
	}
	return fmt.Sprintf("Permission denied: verb %q on resource %q in namespace %q is outside the approved permission matrix.", op.Verb, resource, op.Namespace)
}
