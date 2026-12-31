package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	batchv1 "k8s.io/api/batch/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

const (
	canaryNamespace   = "kimera-admission-canary"
	canaryRun         = "admission-finalizer-canary"
	canaryDeleteJob   = "admission-run-deletion-canary"
	activationAgent   = "kimera-admission-activation/" + harnesskit.Version + "/install"
	canaryMeasurement = "install"
	canaryUUID        = "00000000-0000-4000-8000-000000000001"
	// minTokenSeconds is the apiserver floor for a TokenRequest; it rejects anything shorter.
	minTokenSeconds = 600
)

// canaryJob is a schema-valid suspended Job carrying labels on the Job and pod template.
func canaryJob(namespace, name string, labels map[string]string) *batchv1.Job {
	suspend := true
	pod := harnesskit.ProbePod(namespace, name, "docker.io/library/kimera-canary@sha256:"+strings.Repeat("0", 64), "sleep", "1s")
	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Labels: labels},
		Spec:       batchv1.JobSpec{Suspend: &suspend, Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: pod.Spec}},
	}
}

type activation struct {
	pair, operation string
	attempt         func(context.Context, client.Client) error
}

func (i *installRun) activations() []activation {
	dryRun := client.DryRunAll
	labels := map[string]string{"kimera.dev/run-id": canaryUUID, "kimera.dev/operation-id": canaryUUID}
	holder := canaryUUID
	return []activation{
		{"kimera-runner-admission", "create job", func(ctx context.Context, c client.Client) error {
			return c.Create(ctx, canaryJob(canaryNamespace, "admission-runner-canary-"+canaryMeasurement, labels), dryRun)
		}},
		{"kimera-lock-objects", "create lease", func(ctx context.Context, c client.Client) error {
			return c.Create(ctx, &coordinationv1.Lease{
				ObjectMeta: metav1.ObjectMeta{Namespace: operatorNamespace, Name: "kimera-ms-canary-" + canaryMeasurement},
				Spec:       coordinationv1.LeaseSpec{HolderIdentity: &holder},
			}, dryRun)
		}},
		{"kimera-run-finalizer", "update validationrun", func(ctx context.Context, c client.Client) error {
			run := &validationv1alpha1.ValidationRun{}
			if err := c.Get(ctx, client.ObjectKey{Namespace: operatorNamespace, Name: canaryRun}, run); err != nil {
				return err
			}
			run.Finalizers = nil
			return c.Update(ctx, run, dryRun)
		}},
		{"kimera-recovery-attestation", "create targetquarantine", func(ctx context.Context, c client.Client) error {
			return c.Create(ctx, &validationv1alpha1.TargetQuarantine{
				ObjectMeta: metav1.ObjectMeta{Name: "admission-recovery-canary-" + canaryMeasurement},
				Spec: validationv1alpha1.TargetQuarantineSpec{
					Target:       validationv1alpha1.QuarantineTarget{Namespace: &validationv1alpha1.QuarantineNamespaceTarget{Name: managedNamespace, UID: canaryUUID}},
					RunRef:       validationv1alpha1.QuarantineRunRef{Name: "admission-canary", UID: canaryUUID},
					FailureClass: validationv1alpha1.QuarantineFailurePreconditionMismatch,
					Reason:       "Admission activation canary.",
				},
			}, dryRun)
		}},
		// Sixth pair added by the operation registry: a schema-valid v2 recipe naming an
		// unregistered operation reaches only this policy.
		{"kimera-operation-registry", "create validationrecipe", func(ctx context.Context, c client.Client) error {
			return c.Create(ctx, &validationv1alpha1.ValidationRecipe{
				ObjectMeta: metav1.ObjectMeta{Name: "admission-registry-canary-" + canaryMeasurement},
				Spec: validationv1alpha1.ValidationRecipeSpec{
					Version: "validation-recipe/v2", Preconditions: []string{"namespace_exists"},
					TargetSelector: validationv1alpha1.RecipeTargetSelector{Namespaces: []string{managedNamespace}},
					Risk:           "read_only", ExpectedSignals: []string{"namespace_assessed"},
					EvidenceRequirements: []string{"observation_reference"}, Cleanup: "none", RequiredCapabilities: []string{},
					Operations: []validationv1alpha1.RecipeOperation{{Type: "kimera_canary_unregistered", Parameters: []apicommon.Parameter{}}},
					Budgets:    &validationv1alpha1.RecipeBudgets{Operations: 1, Mutations: 1, WallClockSeconds: 60, Concurrency: 1},
				},
			}, dryRun)
		}},
	}
}

func (i *installRun) record(value map[string]any) error {
	value["time"] = time.Now().UTC()
	return appendJSONL(i.rt.Artifact("admission-activation.jsonl"), value)
}

// denial reports whether err is the exact inventory-derived 422 of one pair.
func denial(err error, prefix string) (bool, map[string]any) {
	var status apierrors.APIStatus
	if !errors.As(err, &status) {
		return false, map[string]any{"error": fmt.Sprint(err)}
	}
	s := status.Status()
	causes := []string{}
	if s.Details != nil {
		for _, cause := range s.Details.Causes {
			causes = append(causes, cause.Message)
		}
	}
	info := map[string]any{"code": s.Code, "reason": s.Reason, "causes": causes}
	for _, cause := range causes {
		if s.Code == 422 && s.Reason == metav1.StatusReasonInvalid && strings.HasPrefix(cause, prefix) {
			return true, info
		}
	}
	return false, info
}

func (i *installRun) admission(ctx context.Context) error {
	dir := i.config("admission")
	inventory, err := auditcompare.ParseAdmissionInventory(dir)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(inventory.Entries)
	if err != nil {
		return fmt.Errorf("encode admission inventory: %w", err)
	}
	if err := i.rt.UpdateState(func(s *harnesskit.State) error {
		s.AdmissionInventory, s.AdmissionInventoryDigest = encoded, inventory.Digest
		return nil
	}); err != nil {
		return err
	}
	objects, err := harnesskit.ReadManifests(dir)
	if err != nil {
		return err
	}
	if err := validateAdmissionObjects(objects); err != nil {
		return err
	}
	if err := i.canaryFixtures(ctx); err != nil {
		return err
	}
	if err := i.apply(ctx, objects); err != nil {
		return err
	}
	if err := i.liveAdmission(ctx, objects); err != nil {
		if err := i.gate("admission-live-equality", err); err != nil {
			return err
		}
	}
	if err := i.activate(ctx, inventory, objects); err != nil {
		return err
	}
	return i.canaryCleanup(ctx)
}

func (i *installRun) canaryFixtures(ctx context.Context) error {
	if err := harnesskit.EnsureNamespace(ctx, i.admin, canaryNamespace); err != nil {
		return err
	}
	if err := i.admin.Client.Create(ctx, canaryJob(managedNamespace, canaryDeleteJob, map[string]string{"kimera.dev/admission-canary": canaryMeasurement})); err != nil {
		return fmt.Errorf("create deletion canary job: %w", err)
	}
	run := &validationv1alpha1.ValidationRun{
		ObjectMeta: metav1.ObjectMeta{Namespace: operatorNamespace, Name: canaryRun, Finalizers: []string{validationv1alpha1.RunCleanupFinalizer}, Labels: map[string]string{"kimera.dev/admission-canary": canaryMeasurement}},
		Spec: validationv1alpha1.ValidationRunSpec{
			RecipeRef: "admission-canary", RecipeDigest: strings.Repeat("a", 64), PlanDigest: strings.Repeat("b", 64),
			Target:   validationv1alpha1.RunTarget{Namespaces: []validationv1alpha1.NamespaceTarget{{Name: managedNamespace}}},
			Deadline: apicommon.Timestamp(time.Now().UTC().Add(time.Hour).Format(time.RFC3339)),
		},
	}
	if err := i.admin.Client.Create(ctx, run); err != nil {
		return fmt.Errorf("create finalizer canary run: %w", err)
	}
	return nil
}

// activate proves every installed pair with a positive dry-run denial within one budget.
func (i *installRun) activate(ctx context.Context, inventory auditcompare.Inventory, objects []*unstructured.Unstructured) error {
	config := rest.CopyConfig(i.admin.Config)
	config.UserAgent = activationAgent
	clients, err := harnesskit.NewClients(config)
	if err != nil {
		return err
	}
	prefixes := map[string]string{}
	for _, entry := range inventory.Entries {
		prefixes[strings.TrimSuffix(entry.PolicyName, ".validation.kimera.dev")] = entry.CausePrefix()
	}
	attempts := i.activations()
	planned := map[string]bool{}
	for _, attempt := range attempts {
		planned[attempt.pair] = true
	}
	// run deletion is proven separately: it needs the controller identity.
	planned["kimera-run-deletion"] = true
	for pair := range prefixes {
		if !planned[pair] {
			return fmt.Errorf("inventoried pair %s has no activation canary", pair)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	for _, attempt := range attempts {
		prefix, ok := prefixes[attempt.pair]
		if !ok {
			return fmt.Errorf("canary pair %s is not inventoried", attempt.pair)
		}
		var info map[string]any
		err := harnesskit.Poll(ctx, time.Minute, 2*time.Second, func(ctx context.Context) (bool, error) {
			err := attempt.attempt(ctx, clients.Client)
			var proven bool
			proven, info = denial(err, prefix)
			if recordErr := i.record(map[string]any{"pair": attempt.pair, "operation": attempt.operation, "dryRun": true, "proven": proven, "result": info}); recordErr != nil {
				return true, recordErr
			}
			if apierrors.IsForbidden(err) {
				return true, fmt.Errorf("canary forbidden: %w", err)
			}
			if proven {
				return true, nil
			}
			return false, fmt.Errorf("not yet denied: %v", info)
		})
		if err != nil {
			if err := i.gate("admission-activation "+attempt.pair, err); err != nil {
				return err
			}
		}
	}
	if err := i.activateExemptions(ctx, prefixes, objects, clients); err != nil {
		return i.gate("admission-exemption-checks", err)
	}
	prefix, ok := prefixes["kimera-run-deletion"]
	if !ok {
		return errors.New("run-deletion pair is not inventoried")
	}
	if err := i.activateRunDeletion(ctx, prefix); err != nil {
		return i.gate("admission-activation kimera-run-deletion", err)
	}
	return nil
}

// activateRunDeletion reaches DELETE admission as the controller identity after exact RBAC proof.
// The impersonated request is audited as the admin user, so it has no ledger entry to match.
func (i *installRun) activateRunDeletion(ctx context.Context, prefix string) error {
	impersonated, err := harnesskit.NewClients(runDeletionConfig(i.admin.Config, activationAgent))
	if err != nil {
		return err
	}
	if err := i.proveRunDeletionRBAC(ctx, i.record); err != nil {
		return err
	}
	var info map[string]any
	attemptErr := harnesskit.Poll(ctx, time.Minute, 2*time.Second, func(ctx context.Context) (bool, error) {
		err := impersonated.Kube.BatchV1().Jobs(managedNamespace).Delete(ctx, canaryDeleteJob, metav1.DeleteOptions{DryRun: []string{metav1.DryRunAll}})
		var proven bool
		proven, info = denial(err, prefix)
		if recordErr := i.record(map[string]any{
			"pair": "kimera-run-deletion", "operation": "delete job as controller", "dryRun": true, "proven": proven, "result": info,
			"impersonateUser": controllerUser, "impersonateGroups": runDeletionGroups,
		}); recordErr != nil {
			return true, recordErr
		}
		if proven {
			return true, nil
		}
		return false, fmt.Errorf("not yet denied: %v", info)
	})
	return attemptErr
}

// controllerToken mints a TokenRequest credential for the controller identity.
func controllerToken(ctx context.Context, admin *harnesskit.Clients, seconds int64) (string, metav1.Time, error) {
	request, err := admin.Kube.CoreV1().ServiceAccounts(operatorNamespace).CreateToken(ctx, "kimera-controller", &authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: &seconds}}, metav1.CreateOptions{})
	if err != nil {
		return "", metav1.Time{}, fmt.Errorf("mint controller token: %w", err)
	}
	return request.Status.Token, request.Status.ExpirationTimestamp, nil
}

type activationCredential struct {
	clients     *harnesskit.Clients
	expires     metav1.Time
	tokenSHA256 string
}

func newActivationCredential(ctx context.Context, admin *harnesskit.Clients, userAgent string) (activationCredential, error) {
	token, expires, err := controllerToken(ctx, admin, minTokenSeconds)
	if err != nil {
		return activationCredential{}, err
	}
	config := rest.AnonymousClientConfig(admin.Config)
	config.BearerToken, config.UserAgent = token, userAgent
	clients, err := harnesskit.NewClients(config)
	if err != nil {
		return activationCredential{}, err
	}
	return activationCredential{clients: clients, expires: expires, tokenSHA256: digest(token)}, nil
}

// runDeletionGroups carries RBAC for the canary: the controller holds no Job-delete grant, so
// harness cluster-admin impersonates its username for admission and system:masters for RBAC.
var runDeletionGroups = []string{"system:masters"}

func runDeletionConfig(admin *rest.Config, userAgent string) *rest.Config {
	config := rest.CopyConfig(admin)
	config.UserAgent = userAgent
	config.Impersonate = rest.ImpersonationConfig{UserName: controllerUser, Groups: runDeletionGroups}
	return config
}

func runDeletionPropagationSpec() authorizationv1.SubjectAccessReviewSpec {
	return authorizationv1.SubjectAccessReviewSpec{
		User: controllerUser, Groups: runDeletionGroups,
		ResourceAttributes: &authorizationv1.ResourceAttributes{
			Verb: "delete", Group: "batch", Resource: "jobs", Namespace: managedNamespace,
		},
	}
}

func (i *installRun) proveRunDeletionRBAC(ctx context.Context, record func(map[string]any) error) error {
	spec := runDeletionPropagationSpec()
	return harnesskit.Poll(ctx, 30*time.Second, 2*time.Second, func(ctx context.Context) (bool, error) {
		status, err := i.review(ctx, spec)
		if recordErr := record(map[string]any{"recordType": "sar-preflight", "spec": spec, "status": status, "error": fmt.Sprint(err)}); recordErr != nil {
			return true, recordErr
		}
		if err != nil {
			return false, err
		}
		if status.Allowed && !status.Denied && status.EvaluationError == "" {
			return true, nil
		}
		return false, fmt.Errorf("run-deletion RBAC not visible: %+v", status)
	})
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// canaryCleanup removes the finalizer as the controller, then everything as cluster-admin.
func (i *installRun) canaryCleanup(ctx context.Context) error {
	token, expires, err := controllerToken(ctx, i.admin, minTokenSeconds)
	if err != nil {
		return err
	}
	config := rest.AnonymousClientConfig(i.admin.Config)
	config.BearerToken, config.UserAgent = token, activationAgent
	controller, err := harnesskit.NewClients(config)
	if err != nil {
		return err
	}
	run := &validationv1alpha1.ValidationRun{}
	key := client.ObjectKey{Namespace: operatorNamespace, Name: canaryRun}
	if err := harnesskit.Poll(ctx, 30*time.Second, time.Second, func(ctx context.Context) (bool, error) {
		if err := i.admin.Client.Get(ctx, key, run); err != nil {
			return false, err
		}
		run.Finalizers = nil
		err := controller.Client.Update(ctx, run)
		return err == nil, err
	}); err != nil {
		return fmt.Errorf("remove canary finalizer: %w", err)
	}
	job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Namespace: managedNamespace, Name: canaryDeleteJob}}
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: canaryNamespace}}
	for _, object := range []client.Object{run, job, namespace} {
		if err := i.admin.Client.Delete(ctx, object, client.PropagationPolicy(metav1.DeletePropagationBackground)); client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("delete canary fixture: %w", err)
		}
	}
	if err := errors.Join(
		absent(ctx, i.admin.Client, key, &validationv1alpha1.ValidationRun{}),
		absent(ctx, i.admin.Client, client.ObjectKeyFromObject(job), &batchv1.Job{}),
		absent(ctx, i.admin.Client, client.ObjectKey{Name: canaryNamespace}, &corev1.Namespace{}),
	); err != nil {
		return err
	}
	return i.rt.UpdateState(func(s *harnesskit.State) error {
		s.ActivationTokenMetadata = append(s.ActivationTokenMetadata, harnesskit.ActivationToken{Purpose: "canary-cleanup", ExpiresAt: expires.UTC().Format(time.RFC3339), SHA256: digest(token)})
		return nil
	})
}

func validateAdmissionObjects(objects []*unstructured.Unstructured) error {
	for _, object := range objects {
		if err := harnesskit.CheckMeasurementAdmission(object); err != nil {
			return fmt.Errorf("admission measurement input: %w", err)
		}
	}
	return nil
}

func (i *installRun) liveAdmission(ctx context.Context, files []*unstructured.Unstructured) error {
	var errs []error
	for _, file := range files {
		live := &unstructured.Unstructured{}
		live.SetGroupVersionKind(file.GroupVersionKind())
		if err := i.admin.Client.Get(ctx, client.ObjectKey{Name: file.GetName()}, live); err != nil {
			return fmt.Errorf("read live %s: %w", file.GetName(), err)
		}
		errs = append(errs, harnesskit.CompareLiveAdmission(file, live))
	}
	return errors.Join(errs...)
}
