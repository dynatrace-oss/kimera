package auditcompare

import "time"

// Audit stages the capture policy emits.
const (
	StageResponseStarted  = "ResponseStarted"
	StageResponseComplete = "ResponseComplete"
	StagePanic            = "Panic"
)

// Username is the authenticated user of an audit event.
type Username struct {
	Username string   `json:"username"`
	Groups   []string `json:"groups,omitempty"`
}

// ObjectRef is the audited resource reference; absent fields are empty strings.
type ObjectRef struct {
	APIGroup    string `json:"apiGroup"`
	Resource    string `json:"resource"`
	Subresource string `json:"subresource"`
	Namespace   string `json:"namespace"`
	Name        string `json:"name"`
}

// ResourceAttributes is the reviewed permission of a SelfSubjectAccessReview.
type ResourceAttributes struct {
	Namespace   string `json:"namespace"`
	Verb        string `json:"verb"`
	Group       string `json:"group"`
	Resource    string `json:"resource"`
	Subresource string `json:"subresource"`
	Name        string `json:"name"`
}

// AuditEvent is one audit.k8s.io/v1 event reduced to the comparison input.
type AuditEvent struct {
	AuditID                  string     `json:"auditID"`
	Stage                    string     `json:"stage"`
	Verb                     string     `json:"verb"`
	RequestURI               string     `json:"requestURI"`
	User                     Username   `json:"user"`
	Impersonated             bool       `json:"impersonated"`
	UserAgent                string     `json:"userAgent"`
	ObjectRef                *ObjectRef `json:"objectRef,omitempty"`
	Code                     int        `json:"code"`
	Reason                   string     `json:"reason,omitempty"`
	Message                  string     `json:"message,omitempty"`
	Causes                   []string   `json:"causes,omitempty"`
	StageTimestamp           time.Time  `json:"stageTimestamp"`
	RequestReceivedTimestamp time.Time  `json:"requestReceivedTimestamp"`
	// Set only for selfsubjectaccessreviews create events.
	SSARSpec            *ResourceAttributes `json:"ssarSpec,omitempty"`
	SSARAllowed         *bool               `json:"ssarAllowed,omitempty"`
	SSARDenied          *bool               `json:"ssarDenied,omitempty"`
	SSAREvaluationError *string             `json:"ssarEvaluationError,omitempty"`
}
