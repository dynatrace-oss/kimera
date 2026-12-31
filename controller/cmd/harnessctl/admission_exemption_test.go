package main

import (
	"maps"
	"net/http"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

const (
	testExemptionPrefix  = "ValidatingAdmissionPolicy 'kimera-runner-admission' with binding 'kimera-runner-admission' denied request: "
	testDigestMessage    = "run workloads must carry the run-id and operation-id labels"
	testRunnerPolicyName = "kimera-runner-admission.validation.kimera.dev"
)

func invalidStatus(causes ...string) error {
	details := &metav1.StatusDetails{}
	for _, cause := range causes {
		details.Causes = append(details.Causes, metav1.StatusCause{Message: cause})
	}
	return &apierrors.StatusError{ErrStatus: metav1.Status{
		Code: http.StatusUnprocessableEntity, Reason: metav1.StatusReasonInvalid, Details: details,
	}}
}

func runnerPolicy(messages ...string) *unstructured.Unstructured {
	validations := []any{}
	for _, message := range messages {
		validations = append(validations, map[string]any{"message": message})
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"kind":     "ValidatingAdmissionPolicy",
		"metadata": map[string]any{"name": testRunnerPolicyName},
		"spec":     map[string]any{"validations": validations},
	}}
}

func TestRunnerImageCause(t *testing.T) {
	tests := []struct {
		name    string
		objects []*unstructured.Unstructured
		want    string
		wantErr bool
	}{
		{name: "one labels message", objects: []*unstructured.Unstructured{runnerPolicy("other", testDigestMessage)},
			want: testExemptionPrefix + testDigestMessage},
		{name: "message absent", objects: []*unstructured.Unstructured{runnerPolicy("other")}, wantErr: true},
		{name: "message duplicated", objects: []*unstructured.Unstructured{runnerPolicy(testDigestMessage, testDigestMessage)}, wantErr: true},
		{name: "policy missing", objects: []*unstructured.Unstructured{}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := runnerLabelsCause(tt.objects, testExemptionPrefix)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("runnerLabelsCause() error = nil, want error (got %q)", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("runnerLabelsCause() error = %v", err)
			}
			if got != tt.want {
				t.Fatalf("runnerLabelsCause() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRunnerImageCauseCheckedInPolicy(t *testing.T) {
	objects, err := harnesskit.ReadManifests("../../config/admission")
	if err != nil {
		t.Fatalf("read checked-in admission manifests: %v", err)
	}
	got, err := runnerLabelsCause(objects, testExemptionPrefix)
	if err != nil {
		t.Fatalf("runnerLabelsCause() error = %v", err)
	}
	if want := testExemptionPrefix + testDigestMessage; got != want {
		t.Fatalf("runnerLabelsCause() = %q, want %q", got, want)
	}
}

func TestExemptionPod(t *testing.T) {
	for _, check := range harnesskit.ExemptionChecks() {
		t.Run(check.Name, func(t *testing.T) {
			pod := exemptionPod(check)
			if pod.Name != check.Name || pod.Namespace != managedNamespace {
				t.Fatalf("pod = %s/%s, want %s/%s", pod.Namespace, pod.Name, managedNamespace, check.Name)
			}
			if !maps.Equal(pod.Labels, check.Labels) {
				t.Fatalf("pod labels = %v, want %v", pod.Labels, check.Labels)
			}
			image := pod.Spec.Containers[0].Image
			if image != exemptionImage || strings.Contains(image, "@sha256:") {
				t.Fatalf("pod image = %q, want tagged %q", image, exemptionImage)
			}
		})
	}
}

func TestExemptionOutcome(t *testing.T) {
	allowed := harnesskit.ExemptionChecks()[0]
	denied := harnesskit.ExemptionChecks()[1]
	tests := []struct {
		name      string
		check     harnesskit.ExemptionCheck
		err       error
		wantProof bool
	}{
		{name: "allowed create succeeds", check: allowed, err: nil, wantProof: true},
		{name: "allowed create rejected", check: allowed, err: invalidStatus(testExemptionPrefix + testDigestMessage)},
		{name: "denied with prefixed cause", check: denied, err: invalidStatus("unrelated", testExemptionPrefix+testDigestMessage), wantProof: true},
		{name: "denied with foreign cause", check: denied, err: invalidStatus("unrelated")},
		{name: "denied but admitted", check: denied, err: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proven, info := exemptionOutcome(tt.check, tt.err, testExemptionPrefix)
			if proven != tt.wantProof {
				t.Fatalf("exemptionOutcome() proven = %v, want %v (info %v)", proven, tt.wantProof, info)
			}
			if tt.check.Outcome == harnesskit.ExemptionAllowed && tt.wantProof && info["code"] != http.StatusCreated {
				t.Fatalf("allowed info code = %v, want %d", info["code"], http.StatusCreated)
			}
		})
	}
}

func TestExemptionRecordKeys(t *testing.T) {
	check := harnesskit.ExemptionChecks()[3]
	record := exemptionRecord(check, true, map[string]any{"code": 422})
	want := []string{"trial", "exemption", "identity", "labels", "dryRun", "proven", "result"}
	if len(record) != len(want) {
		t.Fatalf("record has %d keys, want %d: %v", len(record), len(want), record)
	}
	for _, key := range want {
		if _, ok := record[key]; !ok {
			t.Fatalf("record misses key %s", key)
		}
	}
	if record["trial"] != "initial" || record["exemption"] != check.Name || record["identity"] != "cluster-admin" {
		t.Fatalf("record header = %v", record)
	}
	if record["dryRun"] != true || record["proven"] != true {
		t.Fatalf("record dryRun/proven = %v/%v", record["dryRun"], record["proven"])
	}
}

func TestExemptionControllerIdentity(t *testing.T) {
	if got := harnesskit.ExemptionChecks()[0].Identity; got != controllerUser {
		t.Fatalf("controller exemption identity = %q, want controllerUser %q", got, controllerUser)
	}
}
