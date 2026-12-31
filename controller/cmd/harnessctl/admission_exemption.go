package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

// exemptionImage is tagged, not digest-pinned. The Pod carries no run labels, so the runner policy's
// run-label rule is the first to deny a non-exempt request.
const exemptionImage = "docker.io/library/kimera-canary:tagged"

// runnerLabelsCause returns the runner policy's run-label message under prefix. The policy reports
// only its first failing validation, which is this one for an unlabeled Pod.
func runnerLabelsCause(objects []*unstructured.Unstructured, prefix string) (string, error) {
	const message = "run workloads must carry the run-id and operation-id labels"
	for _, object := range objects {
		if object.GetKind() != "ValidatingAdmissionPolicy" || object.GetName() != "kimera-runner-admission.validation.kimera.dev" {
			continue
		}
		validations, found, err := unstructured.NestedSlice(object.Object, "spec", "validations")
		if err != nil || !found {
			return "", fmt.Errorf("%s: validations missing", object.GetName())
		}
		count := 0
		for _, validation := range validations {
			if fields, ok := validation.(map[string]any); ok && fields["message"] == message {
				count++
			}
		}
		if count != 1 {
			return "", fmt.Errorf("%s: want one %q message, found %d", object.GetName(), message, count)
		}
		return prefix + message, nil
	}
	return "", errors.New("runner admission policy missing")
}

// exemptionPod builds the dry-run Pod of one exemption request.
func exemptionPod(check harnesskit.ExemptionCheck) *corev1.Pod {
	pod := harnesskit.ProbePod(managedNamespace, check.Name, exemptionImage, "sleep", "1s")
	pod.Labels = maps.Clone(check.Labels)
	return pod
}

// exemptionOutcome reports whether one request returned the outcome its check requires.
func exemptionOutcome(check harnesskit.ExemptionCheck, err error, prefix string) (bool, map[string]any) {
	if check.Outcome == harnesskit.ExemptionDenied {
		return denial(err, prefix)
	}
	if err != nil {
		_, info := denial(err, prefix)
		return false, info
	}
	// Create returns no status on success; 201 is the apiserver create result.
	return true, map[string]any{"code": http.StatusCreated, "causes": []string{}}
}

// exemptionRecord shapes one exemption row for validateExemptionRecord. record adds time.
func exemptionRecord(check harnesskit.ExemptionCheck, proven bool, info map[string]any) map[string]any {
	return map[string]any{
		"trial": "initial", "exemption": check.Name, "identity": check.Identity, "labels": check.Labels,
		"dryRun": check.DryRun, "proven": proven, "result": info,
	}
}

// activateExemptions sends the first four exemption checks once each. Window rows open and close a vap-denial entry.
func (i *installRun) activateExemptions(ctx context.Context, prefixes map[string]string, objects []*unstructured.Unstructured, admin *harnesskit.Clients) error {
	controller, err := newActivationCredential(ctx, i.admin, activationAgent)
	if err != nil {
		return err
	}
	if err := i.rt.UpdateState(func(s *harnesskit.State) error {
		s.ActivationTokenMetadata = append(s.ActivationTokenMetadata, harnesskit.ActivationToken{Purpose: "exemption-activation", ExpiresAt: controller.expires.UTC().Format(time.RFC3339), SHA256: controller.tokenSHA256})
		return nil
	}); err != nil {
		return err
	}
	ledger, err := i.rt.Ledger(i.admin, i.config("admission"))
	if err != nil {
		return err
	}
	for _, check := range harnesskit.ExemptionChecks() {
		prefix, ok := prefixes[check.Pair]
		if !ok {
			return fmt.Errorf("exemption %s pair %s is not inventoried", check.Name, check.Pair)
		}
		c := admin.Client
		if check.Identity == controllerUser {
			c = controller.clients.Client
		}
		if check.Window {
			cause, err := runnerLabelsCause(objects, prefix)
			if err != nil {
				return err
			}
			if _, err := ledger.Append(ctx, auditcompare.Expectation{
				ID: check.Name, Kind: auditcompare.KindWindow, MatchType: auditcompare.MatchVAPDenial,
				Identity: controllerUser, Verb: "create", Resource: "pods", Namespace: managedNamespace, Name: check.Name, Cause: cause,
			}); err != nil {
				return err
			}
		}
		createErr := c.Create(ctx, exemptionPod(check), client.DryRunAll)
		proven, info := exemptionOutcome(check, createErr, prefix)
		errs := []error{i.record(exemptionRecord(check, proven, info))}
		if check.Window {
			errs = append(errs, ledger.Close(ctx, check.Name))
		}
		if apierrors.IsForbidden(createErr) {
			errs = append(errs, fmt.Errorf("exemption %s forbidden: %w", check.Name, createErr))
		}
		if err := errors.Join(errs...); err != nil {
			return err
		}
	}
	return nil
}
