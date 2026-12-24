package runreconcile

import (
	"context"
	"errors"
	"fmt"

	authorizationv1 "k8s.io/api/authorization/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

var ErrPreflightDenied = errors.New("preflight access check denied or indeterminate")

// PreflightDenial is the typed denial surface: it carries the exact failed requirement so
// the permission-classification boundary can name it in the blocked condition without
// parsing server text.
type PreflightDenial struct {
	Requirement AccessRequirement
}

func (e *PreflightDenial) Error() string { return ErrPreflightDenied.Error() }
func (e *PreflightDenial) Unwrap() error { return ErrPreflightDenied }

// AccessRequirement is one exact controller-identity permission check.
type AccessRequirement struct {
	Group     string
	Resource  string
	Verb      string
	Namespace string
	Name      string
}

// PermissionPreflight evaluates exact access requirements without becoming an authorization boundary.
type PermissionPreflight interface {
	Check(ctx context.Context, requirements []AccessRequirement) error
}

type SSARPreflight struct {
	writer client.Client
}

func NewSSARPreflight(writer client.Client) *SSARPreflight {
	return &SSARPreflight{writer: writer}
}

func (p *SSARPreflight) Check(ctx context.Context, requirements []AccessRequirement) error {
	for _, requirement := range requirements {
		review := &authorizationv1.SelfSubjectAccessReview{
			Spec: authorizationv1.SelfSubjectAccessReviewSpec{
				ResourceAttributes: &authorizationv1.ResourceAttributes{
					Group:     requirement.Group,
					Resource:  requirement.Resource,
					Verb:      requirement.Verb,
					Namespace: requirement.Namespace,
					Name:      requirement.Name,
				},
			},
		}
		if err := p.writer.Create(ctx, review, client.FieldOwner("kimera-operator")); err != nil {
			return fmt.Errorf("create selfsubjectaccessreview: %w", wrapAPIError(err, permdeny.Operation{Verb: "create", Group: "authorization.k8s.io", Resource: "selfsubjectaccessreviews"}))
		}
		if !review.Status.Allowed || review.Status.Denied || review.Status.EvaluationError != "" {
			return fmt.Errorf("check exact access requirement: %w", &PreflightDenial{Requirement: requirement})
		}
	}
	return nil
}

// preflightDenialMessage renders the static blocked-condition sentence for the exact failed
// requirement, mirroring the permdeny operation message shape without server content.
func preflightDenialMessage(requirement AccessRequirement) string {
	resource := requirement.Resource
	if requirement.Group != "" {
		resource += "." + requirement.Group
	}
	if requirement.Namespace == "" {
		return fmt.Sprintf("Permission denied: verb %q on cluster-scoped resource %q is outside the approved permission matrix.", requirement.Verb, resource)
	}
	return fmt.Sprintf("Permission denied: verb %q on resource %q in namespace %q is outside the approved permission matrix.", requirement.Verb, resource, requirement.Namespace)
}
