package rbacgen

import (
	"strings"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

// Policy object names of the generated admission contract. Each binding carries the same
// name as its policy so the deployment surface reads as one unit.
const (
	PolicyName              = "kimera-runner-admission.validation.kimera.dev"
	DeletePolicyName        = "kimera-run-deletion.validation.kimera.dev"
	FinalizerPolicyName     = "kimera-run-finalizer.validation.kimera.dev"
	LockPolicyName          = "kimera-lock-objects.validation.kimera.dev"
	RecoveryPolicyName      = "kimera-recovery-attestation.validation.kimera.dev"
	RunLabelKey             = "kimera.dev/run-id"
	OpLabelKey              = "kimera.dev/operation-id"
	TargetLockNamePrefix    = "kimera-tl-"
	SemaphoreLockNamePrefix = "kimera-ms-"
)

// kindBoth normalizes one podspec-level check across the two matched kinds. The disjunctive
// kind guard is load-bearing at runtime: CEL && and || short-circuit, so a Pod admission
// never evaluates the Job template path, and vice versa. Measured type-clean at both
// pinned minors (v1.35.0 and the v1.30.3 floor).
func kindBoth(check func(spec string) string) string {
	return "(object.kind == 'Pod' && (" + check("object.spec") + ")) || (object.kind == 'Job' && (" + check("object.spec.template.spec") + "))"
}

// allContainers wraps one per-container check over the three container lists of a podspec.
// initContainers and ephemeralContainers are optional fields; the has() guards keep
// evaluation total when they are absent.
func allContainers(spec, check string) string {
	return spec + ".containers.all(c, " + check + ")" +
		" && (!has(" + spec + ".initContainers) || " + spec + ".initContainers.all(c, " + check + "))" +
		" && (!has(" + spec + ".ephemeralContainers) || " + spec + ".ephemeralContainers.all(c, " + check + "))"
}

func celList(items []string) string {
	quoted := make([]string, len(items))
	for i, item := range items {
		quoted[i] = "'" + item + "'"
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

// validation is one CEL validation entry of the policy.
type validation struct {
	Expression string
	Message    string
}

// controllerUsername is the exact user the apiserver authorizes for the controller
// ServiceAccount; the admission boundary keys on this string and no other actor.
func controllerUsername(m *Matrix) string {
	return "system:serviceaccount:" + m.Render.OperatorNamespace + ":" + m.Controller.ServiceAccount
}

// Both control-plane identities are required because the job controller's identity is
// cluster-configuration-dependent (B12.6).
const (
	jobControllerUsername         = "system:serviceaccount:kube-system:job-controller"
	kubeControllerManagerUsername = "system:kube-controller-manager"
)

func metadataRunLabeled(prefix string) string {
	return "(has(" + prefix + ".metadata.labels) && '" + RunLabelKey + "' in " + prefix + ".metadata.labels)"
}

func templateRunLabeled(prefix string) string {
	return "(object.kind == 'Job' && has(" + prefix + ".spec.template.metadata) && has(" + prefix + ".spec.template.metadata.labels) && '" + RunLabelKey + "' in " + prefix + ".spec.template.metadata.labels)"
}

// runLabeled is the B12.7 label test of one object version: metadata counts for Pods and
// Jobs, template metadata counts only for Jobs. The new object's kind gates the template
// access even for oldObject; kind is immutable across an UPDATE, and the guard keeps Pod
// admission from evaluating the Job-only path.
func runLabeled(prefix string) string {
	return "(" + metadataRunLabeled(prefix) + " || " + templateRunLabeled(prefix) + ")"
}

func newObjectLabeled() string {
	return runLabeled("object")
}

// oldObjectLabeled is the same test on the pre-update object. The operation guard
// short-circuits the oldObject access on CREATE, where oldObject is null.
func oldObjectLabeled() string {
	return "(request.operation == 'UPDATE' && " + runLabeled("oldObject") + ")"
}

// scopeEscape is the out-of-scope guard of every create/update validation (B10.1): a
// request escapes the policy only when the actor is not the exact controller identity AND
// neither the new object nor — on UPDATE — the old object carries the run label.
func scopeEscape(m *Matrix) string {
	return "!(request.userInfo.username == '" + controllerUsername(m) + "' || " + newObjectLabeled() + " || " + oldObjectLabeled() + ")"
}

// authorshipValidation renders the amended B12 reservation: a labeled Pod may be authored
// by the exact controller identity or either job-controller control-plane identity, while
// a labeled Job remains controller-only (B12.6). No ownerReference condition is sound
// because finalizer removal also applies to orphaned pods. The expression is self-scoping
// and leads the list, so a non-controller's composite violation surfaces authorship. The
// exemption widens authorship only; the label-keyed B10 shape validations still bind the
// exempt actors (B12.8).
func authorshipValidation(m *Matrix) validation {
	controller := controllerUsername(m)
	podAuthors := celList([]string{controller, jobControllerUsername, kubeControllerManagerUsername})
	podAuthorship := "(object.kind == 'Pod' && request.userInfo.username in " + podAuthors + ")"
	jobAuthorship := "(object.kind == 'Job' && request.userInfo.username == '" + controller + "')"
	return validation{
		Expression: "!(" + newObjectLabeled() + " || " + oldObjectLabeled() + ") || (" + podAuthorship + " || " + jobAuthorship + ")",
		Message: "only the controller may create or update run-labeled workloads, " +
			"except that job-controller identities may create or update run-labeled Pods",
	}
}

// inScope conditions one dimension check on the admission scope: out-of-scope requests
// pass every validation untouched.
func inScope(escape, check string) string {
	return escape + " || (" + check + ")"
}

// validations renders the full validation set of the runner admission policy. The messages
// are contractual: the envtest admission suite pins each fragment to its dimension. The
// authorship validation leads (B12): the apiserver reports only the first failing
// validation, and a non-controller touching run-labeled objects must surface the
// authorship dimension. The label validation follows because a composite violation by the
// controller — creating an unlabeled workload — must surface the boundary dimension, not
// an arbitrary probe default.
func validations(m *Matrix) []validation {
	runners := celList(func() []string {
		out := []string{}
		for _, class := range m.RunnerClasses() {
			out = append(out, RunnerSA(class))
		}
		return out
	}())
	apiRunners := celList(func() []string {
		out := []string{}
		for _, class := range m.APIRunnerClasses() {
			out = append(out, RunnerSA(class))
		}
		return out
	}())
	escape := scopeEscape(m)

	perContainer := func(check string) func(spec string) string {
		return func(spec string) string { return allContainers(spec, check) }
	}
	core := []validation{
		{
			// Every in-scope create or update must carry both run labels on the new
			// object (B10.2): label removal is denied, and a controller create or
			// update of an unlabeled workload is in scope through the actor clause
			// and therefore denied (B10.3).
			Expression: "has(object.metadata.labels) && '" + RunLabelKey + "' in object.metadata.labels && '" + OpLabelKey + "' in object.metadata.labels",
			Message:    "run workloads must carry the run-id and operation-id labels",
		},
		{
			Expression: kindBoth(func(spec string) string {
				return spec + ".serviceAccountName in " + runners
			}),
			Message: "runner serviceAccountName must name an approved runner ServiceAccount",
		},
		{
			// A zero-API operation class must never receive a token: the automount field
			// must be present and false. API-declaring classes may carry the bound
			// projected token Kubernetes supplies in-Pod.
			Expression: kindBoth(func(spec string) string {
				return spec + ".serviceAccountName in " + apiRunners +
					" || (has(" + spec + ".automountServiceAccountToken) && " + spec + ".automountServiceAccountToken == false)"
			}),
			Message: "API token automount requires an operation class with Kubernetes API access",
		},
		{
			// The token boundary covers explicit projection as well as automount (B10.4):
			// a zero-API class must not receive the token through a projected
			// serviceAccountToken volume source either.
			Expression: kindBoth(func(spec string) string {
				return spec + ".serviceAccountName in " + apiRunners +
					" || (!has(" + spec + ".volumes) || " + spec + ".volumes.all(v, !has(v.projected) || !has(v.projected.sources) || v.projected.sources.all(s, !has(s.serviceAccountToken))))"
			}),
			Message: "projected service-account tokens require an operation class with Kubernetes API access",
		},
		{
			// Secret contents are out of bounds for every runner workload in v1 (B10.5):
			// consuming them would bypass the no-secret-read boundary through pod logs.
			Expression: kindBoth(func(spec string) string {
				return "!has(" + spec + ".volumes) || " + spec + ".volumes.all(v, !has(v.secret))"
			}),
			Message: "secret volumes are not approved",
		},
		{
			Expression: kindBoth(func(spec string) string {
				return "!has(" + spec + ".volumes) || " + spec + ".volumes.all(v, !has(v.projected) || !has(v.projected.sources) || v.projected.sources.all(s, !has(s.secret)))"
			}),
			Message: "projected secret sources are not approved",
		},
		{
			Expression: kindBoth(perContainer("!has(c.envFrom) || c.envFrom.all(e, !has(e.secretRef))")),
			Message:    "envFrom secret references are not approved",
		},
		{
			Expression: kindBoth(perContainer("!has(c.env) || c.env.all(e, !has(e.valueFrom) || !has(e.valueFrom.secretKeyRef))")),
			Message:    "environment secret references are not approved",
		},
		{
			Expression: kindBoth(perContainer("has(c.image) && c.image.matches('^[^@]+@sha256:[0-9a-f]{64}$')")),
			Message:    "container images must be pinned by sha256 digest",
		},
		{
			Expression: kindBoth(perContainer("has(c.securityContext) && has(c.securityContext.readOnlyRootFilesystem) && c.securityContext.readOnlyRootFilesystem == true")),
			Message:    "read-only root filesystem is required",
		},
		{
			// Privileged evaluates before privilege-escalation: the apiserver reports only
			// the first failing validation, and a privileged container can never satisfy
			// the escalation dimension natively, so this order is the only one under which
			// both dimension messages stay observable.
			Expression: kindBoth(perContainer("!has(c.securityContext) || !has(c.securityContext.privileged) || c.securityContext.privileged == false")),
			Message:    "privileged containers are not approved",
		},
		{
			Expression: kindBoth(perContainer("has(c.securityContext) && has(c.securityContext.allowPrivilegeEscalation) && c.securityContext.allowPrivilegeEscalation == false")),
			Message:    "privilege escalation must be disabled",
		},
		{
			Expression: kindBoth(perContainer("has(c.securityContext) && has(c.securityContext.capabilities) && has(c.securityContext.capabilities.drop) && 'ALL' in c.securityContext.capabilities.drop")),
			Message:    "capabilities must be dropped",
		},
		{
			Expression: kindBoth(perContainer("!has(c.securityContext) || !has(c.securityContext.capabilities) || !has(c.securityContext.capabilities.add) || size(c.securityContext.capabilities.add) == 0")),
			Message:    "adding capabilities is not approved",
		},
		{
			Expression: kindBoth(perContainer("has(c.resources) && has(c.resources.requests) && has(c.resources.limits) && 'cpu' in c.resources.requests && 'memory' in c.resources.requests && 'cpu' in c.resources.limits && 'memory' in c.resources.limits")),
			Message:    "resource requests and limits are required",
		},
		{
			// Pod-level runAsNonRoot is required, and no container may override it back
			// to false: container securityContext wins over the pod default at runtime.
			Expression: kindBoth(func(spec string) string {
				podLevel := "has(" + spec + ".securityContext) && has(" + spec + ".securityContext.runAsNonRoot) && " + spec + ".securityContext.runAsNonRoot == true"
				return podLevel + " && " + allContainers(spec, "!has(c.securityContext) || !has(c.securityContext.runAsNonRoot) || c.securityContext.runAsNonRoot == true")
			}),
			Message: "runAsNonRoot is required",
		},
		{
			// Same shape as runAsNonRoot: the pod default is required, containers may
			// not relax it. An explicit container-level RuntimeDefault is harmless.
			Expression: kindBoth(func(spec string) string {
				podLevel := "has(" + spec + ".securityContext) && has(" + spec + ".securityContext.seccompProfile) && has(" + spec + ".securityContext.seccompProfile.type) && " + spec + ".securityContext.seccompProfile.type == 'RuntimeDefault'"
				return podLevel + " && " + allContainers(spec, "!has(c.securityContext) || !has(c.securityContext.seccompProfile) || !has(c.securityContext.seccompProfile.type) || c.securityContext.seccompProfile.type == 'RuntimeDefault'")
			}),
			Message: "seccomp RuntimeDefault is required",
		},
		{
			Expression: kindBoth(func(spec string) string {
				return "(!has(" + spec + ".hostNetwork) || " + spec + ".hostNetwork == false)" +
					" && (!has(" + spec + ".hostPID) || " + spec + ".hostPID == false)" +
					" && (!has(" + spec + ".hostIPC) || " + spec + ".hostIPC == false)"
			}),
			Message: "host namespaces are not approved",
		},
		{
			Expression: kindBoth(func(spec string) string {
				return "!has(" + spec + ".volumes) || " + spec + ".volumes.all(v, !has(v.hostPath))"
			}),
			Message: "hostPath volumes are not approved",
		},
		{
			Expression: kindBoth(func(spec string) string {
				return "has(" + spec + ".activeDeadlineSeconds) && " + spec + ".activeDeadlineSeconds > 0"
			}),
			Message: "activeDeadlineSeconds is required",
		},
		{
			Expression: "object.kind != 'Job' || (has(object.spec.activeDeadlineSeconds) && object.spec.activeDeadlineSeconds > 0)",
			Message:    "activeDeadlineSeconds is required",
		},
		{
			Expression: "object.kind != 'Job' || (has(object.spec.ttlSecondsAfterFinished) && object.spec.ttlSecondsAfterFinished >= 0)",
			Message:    "ttlSecondsAfterFinished is required",
		},
		{
			Expression: "object.kind != 'Job' || (has(object.spec.template.metadata) && has(object.spec.template.metadata.labels) && '" + RunLabelKey + "' in object.spec.template.metadata.labels && '" + OpLabelKey + "' in object.spec.template.metadata.labels)",
			Message:    "job pod template must carry Kimera run labels",
		},
	}
	out := make([]validation, 0, len(core)+1)
	out = append(out, authorshipValidation(m))
	for _, v := range core {
		out = append(out, validation{Expression: inScope(escape, v.Expression), Message: v.Message})
	}
	return out
}

// policyDocument renders one policy skeleton: name, operations and resources vary per
// policy of the contract; the validations carry the substance. Server-defaulted match
// fields are spelled out so the applied object equals the live object.
func policyDocument(name string, rules []obj, validationsYAML []obj) obj {
	return obj{
		"apiVersion": "admissionregistration.k8s.io/v1",
		"kind":       "ValidatingAdmissionPolicy",
		"metadata":   obj{"name": name},
		"spec": obj{
			"failurePolicy": "Fail",
			"matchConstraints": obj{
				"matchPolicy":       "Equivalent",
				"namespaceSelector": obj{},
				"objectSelector":    obj{},
				"resourceRules":     rules,
			},
			"validations": validationsYAML,
		},
	}
}

// admissionProbeExemption renders the approved dry-run exemption (ratification 4): the
// runner policy is skipped only for a nonpersisting controller-issued CREATE probe carrying
// the probe marker. A real CREATE with the same labels does not match because dryRun is
// absent or false, and dry-run UPDATE receives no exemption in v1.
func admissionProbeExemption(m *Matrix) obj {
	return obj{
		"name": "admission-probe-dry-run-exemption",
		"expression": "!(request.userInfo.username == '" + controllerUsername(m) + "'" +
			" && request.operation == 'CREATE'" +
			" && has(request.dryRun) && request.dryRun == true" +
			" && object.kind == 'Pod'" +
			" && has(object.metadata.labels)" +
			" && 'kimera.dev/admission-probe' in object.metadata.labels" +
			" && object.metadata.labels['kimera.dev/admission-probe'] == 'true')",
	}
}

func bindingDocument(name string) obj {
	return obj{
		"apiVersion": "admissionregistration.k8s.io/v1",
		"kind":       "ValidatingAdmissionPolicyBinding",
		"metadata":   obj{"name": name},
		"spec": obj{
			"policyName":        name,
			"validationActions": []string{"Deny"},
		},
	}
}

func resourceRule(operations []string, group, resource string) obj {
	return resourceRuleVersion(operations, group, "v1", resource)
}

func resourceRuleVersion(operations []string, group, version, resource string) obj {
	return obj{
		"operations":  operations,
		"apiGroups":   []string{group},
		"apiVersions": []string{version},
		"resources":   []string{resource},
		"scope":       "*",
	}
}

func finalizerCarries(prefix string) string {
	return "(has(" + prefix + ".metadata.finalizers) && '" + validationv1alpha1.RunCleanupFinalizer + "' in " + prefix + ".metadata.finalizers)"
}

func finalizerValidation(m *Matrix) obj {
	removal := finalizerCarries("oldObject") + " && !" + finalizerCarries("object")
	return obj{
		"expression": "!(" + removal + ") || request.userInfo.username == '" + controllerUsername(m) + "'",
		"message":    "only the controller may remove the validation run cleanup finalizer",
	}
}

func lockObjectTarget(m *Matrix, prefix string) string {
	metadata := prefix + ".metadata"
	managed := celList(m.Render.ManagedNamespaces)
	targetLock := "(request.namespace in " + managed + " && " + metadata + ".name.startsWith('" + TargetLockNamePrefix + "'))"
	semaphore := "(request.namespace == '" + m.Render.OperatorNamespace + "' && " + metadata + ".name.startsWith('" + SemaphoreLockNamePrefix + "'))"
	return "(" + targetLock + " || " + semaphore + ")"
}

func lockValidation(m *Matrix) obj {
	targeted := "(request.operation != 'DELETE' && " + lockObjectTarget(m, "object") + ") || (request.operation == 'DELETE' && " + lockObjectTarget(m, "oldObject") + ")"
	return obj{
		"expression": "!(" + targeted + ") || request.userInfo.username == '" + controllerUsername(m) + "'",
		"message":    "only the controller may create, update or delete Kimera lock leases",
	}
}

func recoveryValidation(m *Matrix) obj {
	return obj{
		"expression": "(object.kind == 'RunRecoveryRecord' && object.spec.actor == request.userInfo.username) || (object.kind == 'TargetQuarantine' && request.userInfo.username == '" + controllerUsername(m) + "')",
		"message":    "recovery actors must match the authenticated creator; only the controller may write target quarantines",
	}
}

// renderAdmissionArtifacts renders the ValidatingAdmissionPolicies and their bindings. The
// approved runner list is rendered statically from the matrix (B4): operators change the
// runner set by changing the rendered artifact, and the generation diff detects drift.
//
// The first two policies carry the corrected contract of B10. The create/update policy
// matches every pod and job without an object selector — a selector sees only the new object
// and cannot express the actor dimension, so the scope decision lives inside the validations
// (scopeEscape). The deletion policy matches DELETE only: RBAC cannot label-scope delete,
// so the exact controller identity may delete solely objects whose old object carries the
// run label; every other actor passes untouched. The remaining policies carry the TICKET
// finalizer, lock-object and recovery-attestation boundaries.
func renderAdmissionArtifacts(m *Matrix) []Artifact {
	validationsYAML := []obj{}
	for _, v := range validations(m) {
		validationsYAML = append(validationsYAML, obj{"expression": v.Expression, "message": v.Message})
	}
	policy := policyDocument(PolicyName, []obj{
		resourceRule([]string{"CREATE", "UPDATE"}, "", "pods"),
		resourceRule([]string{"CREATE", "UPDATE"}, "batch", "jobs"),
	}, validationsYAML)
	policy["spec"].(obj)["matchConditions"] = []obj{admissionProbeExemption(m)}

	deleteValidation := obj{
		"expression": "request.userInfo.username != '" + controllerUsername(m) + "' || (has(oldObject.metadata.labels) && '" + RunLabelKey + "' in oldObject.metadata.labels)",
		"message":    "the controller may delete only run-labeled pods and jobs",
	}
	deletePolicy := policyDocument(DeletePolicyName, []obj{
		resourceRule([]string{"DELETE"}, "", "pods"),
		resourceRule([]string{"DELETE"}, "batch", "jobs"),
	}, []obj{deleteValidation})

	finalizerPolicy := policyDocument(FinalizerPolicyName, []obj{
		resourceRuleVersion([]string{"UPDATE"}, "validation.kimera.dev", "v1alpha1", "validationruns"),
		resourceRuleVersion([]string{"UPDATE"}, "validation.kimera.dev", "v1alpha1", "validationruns/status"),
	}, []obj{finalizerValidation(m)})

	lockPolicy := policyDocument(LockPolicyName, []obj{
		resourceRule([]string{"CREATE", "UPDATE", "DELETE"}, "coordination.k8s.io", "leases"),
	}, []obj{lockValidation(m)})

	recoveryPolicy := policyDocument(RecoveryPolicyName, []obj{
		resourceRuleVersion([]string{"CREATE"}, "validation.kimera.dev", "v1alpha1", "runrecoveryrecords"),
		resourceRuleVersion([]string{"CREATE", "UPDATE"}, "validation.kimera.dev", "v1alpha1", "targetquarantines"),
	}, []obj{recoveryValidation(m)})

	return []Artifact{
		{File: "validatingadmissionpolicy-" + PolicyName + ".yaml", Object: policy},
		{File: "validatingadmissionpolicybinding-" + PolicyName + ".yaml", Object: bindingDocument(PolicyName)},
		{File: "validatingadmissionpolicy-" + DeletePolicyName + ".yaml", Object: deletePolicy},
		{File: "validatingadmissionpolicybinding-" + DeletePolicyName + ".yaml", Object: bindingDocument(DeletePolicyName)},
		{File: "validatingadmissionpolicy-" + FinalizerPolicyName + ".yaml", Object: finalizerPolicy},
		{File: "validatingadmissionpolicybinding-" + FinalizerPolicyName + ".yaml", Object: bindingDocument(FinalizerPolicyName)},
		{File: "validatingadmissionpolicy-" + LockPolicyName + ".yaml", Object: lockPolicy},
		{File: "validatingadmissionpolicybinding-" + LockPolicyName + ".yaml", Object: bindingDocument(LockPolicyName)},
		{File: "validatingadmissionpolicy-" + RecoveryPolicyName + ".yaml", Object: recoveryPolicy},
		{File: "validatingadmissionpolicybinding-" + RecoveryPolicyName + ".yaml", Object: bindingDocument(RecoveryPolicyName)},
	}
}
