package settle

import (
	"crypto/rand"
	"fmt"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
	"github.com/dynatrace-oss/kimera/controller/operations"
	operationassert "github.com/dynatrace-oss/kimera/controller/operations/assert"
)

// TrialLabel marks every per-trial fixture and measurement-created object.
const TrialLabel = "kimera.dev/settle-probe-trial"

const (
	probeComponent = "kimera-settle-probe"
	fakeImage      = "docker.io/library/kimera-canary@sha256:"
)

var kinds = map[string]string{
	"selfsubjectaccessreviews": "SelfSubjectAccessReview", "approvalnonces": "ApprovalNonce", "targetquarantines": "TargetQuarantine",
	"leases": "Lease", "events": "Event", "operationoutputs": "OperationOutput", "pods": "Pod", "validationruns": "ValidationRun",
	"validationapprovals": "ValidationApproval", "runrecoveryrecords": "RunRecoveryRecord", "emergencycontrols": "EmergencyControl",
	"validationrecipes": "ValidationRecipe", "services": "Service", "deployments": "Deployment", "statefulsets": "StatefulSet",
	"daemonsets": "DaemonSet", "networkpolicies": "NetworkPolicy",
}

// NewUUID returns a random lowercase version 4 UUID.
func NewUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("draw uuid: %w", err)
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

// ObjectSpec names one schema-valid fixture or measurement object.
type ObjectSpec struct {
	Resource, Namespace, Name, Trial string
	// UID is a fixture run UID; Actor the authenticated setup username.
	UID, Actor string
}

// BuildObject renders a schema-valid object of one resource.
func BuildObject(s ObjectSpec) (*unstructured.Unstructured, error) {
	meta := metav1.ObjectMeta{Namespace: s.Namespace, Name: s.Name, Labels: map[string]string{TrialLabel: s.Trial}}
	now := time.Now().UTC()
	stamp := apicommon.Timestamp(now.Format(time.RFC3339))
	hexA, hexB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	holder, zero, inert := s.UID, int32(0), map[string]string{"kimera.dev/settle-inert": s.Trial}
	pods := corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: inert}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "inert", Image: fakeImage + strings.Repeat("0", 64), Resources: harnesskit.Resources()}}}}
	selector := &metav1.LabelSelector{MatchLabels: inert}
	var object any
	switch s.Resource {
	case "selfsubjectaccessreviews":
		meta = metav1.ObjectMeta{}
		object = &authorizationv1.SelfSubjectAccessReview{Spec: authorizationv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &authorizationv1.ResourceAttributes{Verb: "get", Resource: "namespaces", Name: ManagedNamespace}}}
	case "approvalnonces":
		object = &validationv1alpha1.ApprovalNonce{ObjectMeta: meta, Spec: validationv1alpha1.ApprovalNonceSpec{State: validationv1alpha1.NonceStateConsumed, ReceiptDigest: hexA, KeyID: hexB, Issuer: probeComponent, ExpiresAt: apicommon.Timestamp(now.Add(time.Hour).Format(time.RFC3339)), ConsumedBy: s.UID, ConsumedAt: &stamp}}
	case "targetquarantines":
		object = &validationv1alpha1.TargetQuarantine{ObjectMeta: meta, Spec: validationv1alpha1.TargetQuarantineSpec{
			Target:       validationv1alpha1.QuarantineTarget{Namespace: &validationv1alpha1.QuarantineNamespaceTarget{Name: ManagedNamespace, UID: s.UID}},
			RunRef:       validationv1alpha1.QuarantineRunRef{Name: "settle", UID: s.UID},
			FailureClass: validationv1alpha1.QuarantineFailurePreconditionMismatch, Reason: "Settle measurement fixture."}}
	case "leases":
		acquired := metav1.NewMicroTime(now)
		spec := coordinationv1.LeaseSpec{HolderIdentity: &holder, AcquireTime: &acquired}
		lockForm := ""
		switch {
		case strings.HasPrefix(s.Name, "kimera-ms-"):
			lockForm = "ms"
		case strings.HasPrefix(s.Name, "kimera-tl-w-"):
			lockForm = "w"
		case strings.HasPrefix(s.Name, "kimera-tl-ns-"):
			lockForm = "ns"
		}
		if lockForm != "" {
			meta.Labels["kimera.dev/run-id"], meta.Labels["kimera.dev/lock-target"] = s.UID, lockForm
			meta.Annotations = map[string]string{
				"kimera.dev/holder-run-uid":  s.UID,
				"kimera.dev/holder-run-name": "settle",
				"kimera.dev/holder-instance": s.UID,
			}
		}
		if s.Name == "kimera-controller-leader" {
			leaderHolder := "settle-probe_" + s.UID
			duration, transitions := int32(15), int32(0)
			renew := metav1.NewMicroTime(now)
			spec.HolderIdentity = &leaderHolder
			spec.LeaseDurationSeconds, spec.RenewTime, spec.LeaseTransitions = &duration, &renew, &transitions
		}
		object = &coordinationv1.Lease{ObjectMeta: meta, Spec: spec}
	case "events":
		object = &corev1.Event{ObjectMeta: meta, InvolvedObject: corev1.ObjectReference{APIVersion: "v1", Kind: "ConfigMap", Namespace: s.Namespace, Name: s.Name, UID: types.UID(s.UID)},
			Reason: "SettleProbe", Message: "Settle measurement event.", Source: corev1.EventSource{Component: probeComponent}, Type: corev1.EventTypeNormal, Count: 1, FirstTimestamp: metav1.NewTime(now), LastTimestamp: metav1.NewTime(now)}
	case "operationoutputs":
		registry, err := operations.LoadEmbedded()
		if err != nil {
			return nil, err
		}
		entry, found := registry.LookupOperation("assess_namespace")
		if !found {
			return nil, fmt.Errorf("operation registry lacks assess_namespace")
		}
		inputs := []operations.FactInput{
			{Key: "inventory_error_count", State: operationassert.FactObserved, Value: int64(0), Source: "derived", EvidenceRefs: []string{"fact:derived/" + hexA}},
			{Key: "network_policy_count", State: operationassert.FactObserved, Value: int64(1), Source: "kubernetes_api", EvidenceRefs: []string{"k8s:list/networking.k8s.io/v1/networkpolicies/ns/unguard"}},
			{Key: "service_count", State: operationassert.FactObserved, Value: int64(2), Source: "kubernetes_api", EvidenceRefs: []string{"k8s:list/core/v1/services/ns/unguard"}},
			{Key: "workload_count", State: operationassert.FactObserved, Value: int64(3), Source: "kubernetes_api", EvidenceRefs: []string{"k8s:list/apps/v1/deployments/ns/unguard"}},
		}
		built, err := operations.BuildOutput(entry, hexA, inputs)
		if err != nil {
			return nil, fmt.Errorf("build operation output fixture: %w", err)
		}
		object = &validationv1alpha1.OperationOutput{ObjectMeta: meta, Spec: validationv1alpha1.OperationOutputSpec{RunUID: s.UID, OperationID: s.UID, Output: string(built.Canonical), OutputDigest: built.Digest}}
	case "pods":
		meta.Labels["kimera.dev/run-id"], meta.Labels["kimera.dev/operation-id"] = s.UID, s.UID
		pod := harnesskit.ProbePod(s.Namespace, s.Name, fakeImage+strings.Repeat("0", 64), "sleep", "1s")
		pod.Spec.ServiceAccountName = "kimera-runner-measurement"
		pod.Labels = meta.Labels
		object = pod
	case "validationruns":
		object = &validationv1alpha1.ValidationRun{ObjectMeta: meta, Spec: validationv1alpha1.ValidationRunSpec{RecipeRef: "settle", RecipeDigest: hexA, PlanDigest: hexB,
			Target: validationv1alpha1.RunTarget{Namespaces: []validationv1alpha1.NamespaceTarget{{Name: ManagedNamespace}}}, Deadline: apicommon.Timestamp(now.Add(time.Hour).Format(time.RFC3339))}}
	case "validationapprovals":
		object = &validationv1alpha1.ValidationApproval{ObjectMeta: meta, Spec: validationv1alpha1.ValidationApprovalSpec{Receipt: "a.b.c"}}
	case "runrecoveryrecords":
		object = &validationv1alpha1.RunRecoveryRecord{ObjectMeta: meta, Spec: validationv1alpha1.RunRecoveryRecordSpec{RunRef: validationv1alpha1.RecoveryRunRef{Name: "settle", UID: s.UID, Namespace: OperatorNamespace}, Actor: s.Actor, Reason: "Settle measurement fixture.", RecoverySteps: []string{"none"}}}
	case "emergencycontrols":
		object = &validationv1alpha1.EmergencyControl{ObjectMeta: meta}
	case "validationrecipes":
		object = &validationv1alpha1.ValidationRecipe{ObjectMeta: meta, Spec: validationv1alpha1.ValidationRecipeSpec{
			Version: "validation-recipe/v2", Preconditions: []string{"namespace_exists"},
			TargetSelector: validationv1alpha1.RecipeTargetSelector{Namespaces: []string{ManagedNamespace}},
			Risk:           "read_only", ExpectedSignals: []string{"namespace_assessed"}, EvidenceRequirements: []string{"observation_reference"}, Cleanup: "none", RequiredCapabilities: []string{},
			Operations: []validationv1alpha1.RecipeOperation{{Type: "assess_namespace", Parameters: []apicommon.Parameter{}}},
			Budgets:    &validationv1alpha1.RecipeBudgets{Operations: 1, Mutations: 1, WallClockSeconds: 60, Concurrency: 1}}}
	case "services":
		object = &corev1.Service{ObjectMeta: meta, Spec: corev1.ServiceSpec{Selector: inert, Ports: []corev1.ServicePort{{Port: 80}}}}
	case "deployments":
		object = &appsv1.Deployment{ObjectMeta: meta, Spec: appsv1.DeploymentSpec{Replicas: &zero, Selector: selector, Template: pods}}
	case "statefulsets":
		object = &appsv1.StatefulSet{ObjectMeta: meta, Spec: appsv1.StatefulSetSpec{Replicas: &zero, Selector: selector, Template: pods}}
	case "daemonsets":
		daemon := pods
		daemon.Spec.NodeSelector = map[string]string{"kimera.dev/no-such-node": "true"}
		object = &appsv1.DaemonSet{ObjectMeta: meta, Spec: appsv1.DaemonSetSpec{Selector: selector, Template: daemon}}
	case "networkpolicies":
		object = &networkingv1.NetworkPolicy{ObjectMeta: meta, Spec: networkingv1.NetworkPolicySpec{PodSelector: *selector}}
	default:
		return nil, fmt.Errorf("no fixture builder for %s", s.Resource)
	}
	content, err := runtime.DefaultUnstructuredConverter.ToUnstructured(object)
	if err != nil {
		return nil, fmt.Errorf("convert %s: %w", s.Resource, err)
	}
	out := &unstructured.Unstructured{Object: content}
	gvr := Resource(s.Resource)
	out.SetAPIVersion(gvr.GroupVersion().String())
	out.SetKind(kinds[s.Resource])
	delete(out.Object, "status")
	return out, nil
}

func patchType(declared string) (types.PatchType, error) {
	switch declared {
	case "strategic", "strategic-merge", string(types.StrategicMergePatchType):
		return types.StrategicMergePatchType, nil
	case "merge", string(types.MergePatchType):
		return types.MergePatchType, nil
	}
	return "", fmt.Errorf("unsupported patch type %q", declared)
}
