//go:build kindharness

package behavioral

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit/approvalfixture"
	"github.com/dynatrace-oss/kimera/controller/operations"
	"github.com/dynatrace-oss/kimera/controller/operations/opoutwrite"
)

type runFixture struct {
	recipe *validationv1alpha1.ValidationRecipe
	run    *validationv1alpha1.ValidationRun
}

// newRun creates a v1 read-only recipe, a fixture workload, an optional signed approval and
// the run targeting one namespace.
func newRun(t *testing.T, name, namespace string, approve bool) runFixture {
	t.Helper()
	ctx := t.Context()
	suffix := name + "-" + strconv.FormatInt(time.Now().UnixNano()%1e9, 36)
	replicas := int32(0)
	labels := map[string]string{"app": suffix}
	deployment := harnesskit.ProbePod(namespace, suffix, probeImage(t), "sleep", "1s")
	deployment.Spec.RestartPolicy, deployment.Spec.ActiveDeadlineSeconds = "Always", nil
	if _, err := suite.Admin.Kube.AppsV1().Deployments(namespace).Create(ctx, &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: suffix, Namespace: namespace},
		Spec:       appsv1.DeploymentSpec{Replicas: &replicas, Selector: &metav1.LabelSelector{MatchLabels: labels}, Template: templateOf(deployment, labels)},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	recipe := &validationv1alpha1.ValidationRecipe{
		ObjectMeta: metav1.ObjectMeta{Name: suffix},
		Spec: validationv1alpha1.ValidationRecipeSpec{
			Version: "validation-recipe/v1", Preconditions: []string{"namespace_exists"},
			TargetSelector: validationv1alpha1.RecipeTargetSelector{Namespaces: []string{namespace}},
			Risk:           "read_only", TrustedOperation: "assess_namespace", ExpectedSignals: []string{"namespace_assessed"},
			EvidenceRequirements: []string{"observation_reference"}, Cleanup: "none", RequiredCapabilities: []string{},
		},
	}
	digest := must[string](t)(runplan.RecipeDocumentDigest(recipe.Spec))
	if err := suite.Admin.Client.Create(ctx, recipe); err != nil {
		t.Fatal(err)
	}
	planDigest := strings.Repeat("b", 64)
	run := &validationv1alpha1.ValidationRun{
		ObjectMeta: metav1.ObjectMeta{Name: suffix, Namespace: system},
		Spec: validationv1alpha1.ValidationRunSpec{
			RecipeRef: recipe.Name, RecipeDigest: digest, PlanDigest: planDigest,
			Target:   validationv1alpha1.RunTarget{Namespaces: []validationv1alpha1.NamespaceTarget{{Name: namespace}}},
			Deadline: apicommon.Timestamp(time.Now().UTC().Add(30 * time.Minute).Format(time.RFC3339)),
		},
	}
	if approve {
		run.Spec.ApprovalRef = suffix
		createApproval(t, suffix, namespace, digest, planDigest)
	}
	if err := suite.Admin.Client.Create(ctx, run); err != nil {
		t.Fatal(err)
	}
	if err := suite.Runtime.RecordRun(string(run.UID)); err != nil {
		t.Fatal(err)
	}
	return runFixture{recipe, run}
}

func createApproval(t *testing.T, name, namespace, recipeDigest, planDigest string) {
	t.Helper()
	key := must[[]byte](t)(os.ReadFile(suite.Runtime.Dir + "/signing-key"))
	uid := func(n string) string {
		return string(must[*nsObject](t)(suite.Admin.Kube.CoreV1().Namespaces().Get(t.Context(), n, metav1.GetOptions{})).UID)
	}
	receipt := must[string](t)(approvalfixture.Sign(ed25519.PrivateKey(key), approvalfixture.NewReceipt(approvalfixture.ReceiptFacts{
		Now: time.Now(), Issuer: "kimera-kindharness", Audience: "kimera-operator", ClusterUID: uid("kube-system"), NamespaceUIDs: []string{uid(namespace)},
		RecipeDigest: recipeDigest, PlanDigest: planDigest, PermittedRisk: "read_only", Nonce: "kindharness-" + uuid(t),
	})))
	if err := suite.Admin.Client.Create(t.Context(), &validationv1alpha1.ValidationApproval{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: system},
		Spec:       validationv1alpha1.ValidationApprovalSpec{Receipt: receipt},
	}); err != nil {
		t.Fatal(err)
	}
}

func readRun(ctx context.Context, f runFixture) (*validationv1alpha1.ValidationRun, error) {
	run := &validationv1alpha1.ValidationRun{}
	err := suite.Admin.Client.Get(ctx, client.ObjectKeyFromObject(f.run), run)
	return run, err
}

func condition(run *validationv1alpha1.ValidationRun, kind string) (apicommon.Condition, bool) {
	for _, c := range run.Status.Conditions {
		if c.Type == kind {
			return c, true
		}
	}
	return apicommon.Condition{}, false
}

func waitRun(t *testing.T, f runFixture, bound time.Duration, done func(*validationv1alpha1.ValidationRun) bool) *validationv1alpha1.ValidationRun {
	t.Helper()
	var last *validationv1alpha1.ValidationRun
	err := harnesskit.Poll(t.Context(), bound, time.Second, func(ctx context.Context) (bool, error) {
		run, err := readRun(ctx, f)
		if err != nil {
			return false, err
		}
		last = run
		return done(run), nil
	})
	if err != nil {
		status, _ := json.Marshal(last.Status)
		t.Fatalf("run %s: %v\nstatus %s", f.run.Name, err, status)
	}
	return last
}

func terminal(run *validationv1alpha1.ValidationRun) bool {
	return run.Status.Phase == validationv1alpha1.PhaseCompleted || run.Status.Phase == validationv1alpha1.PhaseManualRecoveryRequired
}

func correlatedObjects(t *testing.T, uid string) int {
	t.Helper()
	selector := metav1.ListOptions{LabelSelector: runexec.LabelRunID + "=" + uid}
	jobs, err := suite.Admin.Kube.BatchV1().Jobs("").List(t.Context(), selector)
	if err != nil {
		t.Fatal(err)
	}
	pods, err := suite.Admin.Kube.CoreV1().Pods("").List(t.Context(), selector)
	if err != nil {
		t.Fatal(err)
	}
	return len(jobs.Items) + len(pods.Items)
}

// harness-row: registered-operation-lifecycle
// The registered trusted operation executes and succeeds.
func TestRegisteredOperationLifecycle(t *testing.T) {
	f := newRun(t, "op-lifecycle", unguard, true)
	run := waitRun(t, f, 3*time.Minute, terminal)
	t.Logf("terminal status %s", must[[]byte](t)(json.Marshal(run.Status)))
	if run.Status.Phase != validationv1alpha1.PhaseCompleted || run.Status.Outcome != validationv1alpha1.OutcomeSucceeded {
		t.Errorf("phase %s outcome %s", run.Status.Phase, run.Status.Outcome)
	}
	for kind, reason := range map[string]string{"ExecutionComplete": "ExecutionFinished", "EvidenceComplete": "EvidenceComplete", "CleanupVerified": "CleanupCompleteSucceeded"} {
		c, ok := condition(run, kind)
		if !ok || c.Status != apicommon.ConditionTrue || c.Reason != reason || c.ObservedGeneration != run.Generation {
			t.Errorf("condition %s: %+v", kind, c)
		}
	}
	if len(run.Status.Receipts) != 1 {
		t.Fatalf("receipts %+v", run.Status.Receipts)
	}
	receipt := run.Status.Receipts[0]
	output := &validationv1alpha1.OperationOutput{}
	if err := suite.Admin.Client.Get(t.Context(), client.ObjectKey{Namespace: system, Name: opoutwrite.Name(receipt.OperationID)}, output); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(output.Spec.Output))
	if receipt.State != "cleanup-verified" || output.Spec.RunUID != string(run.UID) || output.Spec.OperationID != receipt.OperationID ||
		output.Spec.OutputDigest != hex.EncodeToString(sum[:]) || receipt.Result != "opout-sha256:"+output.Spec.OutputDigest {
		t.Errorf("receipt %+v does not match output %+v", receipt, output.Spec)
	}
	nonces := &validationv1alpha1.ApprovalNonceList{}
	if err := suite.Admin.Client.List(t.Context(), nonces); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(nonces.Items, func(n validationv1alpha1.ApprovalNonce) bool { return n.Spec.ConsumedBy == string(run.UID) }) {
		t.Error("no nonce consumption evidence")
	}
	if got := correlatedObjects(t, string(run.UID)); got != 0 {
		t.Errorf("%d executor objects correlated to the run", got)
	}
}

// harness-row: unmanaged-namespace-rejection
// Unmanaged namespace rejection.
func TestUnmanagedNamespaceRejected(t *testing.T) {
	createNamespace(t, "kimera-it-unmanaged")
	f := newRun(t, "unmanaged-ns", "kimera-it-unmanaged", true)
	run := waitRun(t, f, 90*time.Second, func(r *validationv1alpha1.ValidationRun) bool {
		for _, c := range r.Status.Conditions {
			if c.Status == apicommon.ConditionFalse && c.Reason == "NamespaceNotManaged" {
				return true
			}
		}
		return false
	})
	time.Sleep(5 * time.Second)
	later := must[*validationv1alpha1.ValidationRun](t)(readRun(t.Context(), f))
	if c, ok := condition(later, "ExecutionComplete"); ok && c.Status == apicommon.ConditionTrue {
		t.Fatalf("rejected run executed: %+v", c)
	}
	t.Logf("blocked conditions %+v", run.Status.Conditions)
}

// registryRows derives the managed-namespace permissions the registry requires for the
// trusted read-only operation, in the operator's preflight order.
func registryRows(t *testing.T) []runplan.AccessRow {
	t.Helper()
	document := must[*operations.Document](t)(operations.LoadEmbedded())
	sequence := must[operations.ValidatedSequence](t)(operations.ValidateRecipeOperations(validationv1alpha1.ValidationRecipeSpec{
		Version: "validation-recipe/v1", Risk: "read_only", TrustedOperation: "assess_namespace", Cleanup: "none",
	}, document))
	uid := string(must[*nsObject](t)(suite.Admin.Kube.CoreV1().Namespaces().Get(t.Context(), unguard, metav1.GetOptions{})).UID)
	bound := must[[]runplan.BoundInvocation](t)(runplan.Bind(runplan.BindingInput{
		Sequence:   sequence,
		Target:     validationv1alpha1.RunTarget{Namespaces: []validationv1alpha1.NamespaceTarget{{Name: unguard}}},
		Namespaces: []operations.NamespaceIdentity{{Name: unguard, UID: uid}},
	}))
	rows := []runplan.AccessRow{}
	for _, row := range runplan.DeriveAccessRequirements(bound, []string{unguard}, system, false) {
		if row.Namespace == unguard {
			rows = append(rows, row)
		}
	}
	if len(rows) == 0 {
		t.Fatal("registry derives no managed-namespace permission")
	}
	return rows
}

// harness-row: rbac-denial-surfacing
// RBAC denial surfacing.
func TestRBACDenialSurfacing(t *testing.T) {
	bindings := suite.Admin.Kube.RbacV1().RoleBindings(unguard)
	manifest := &rbacv1.RoleBinding{}
	raw := must[[]byte](t)(os.ReadFile(suite.Root + "/controller/config/rbac/rolebinding-unguard-kimera-controller-managed.yaml"))
	if err := yaml.UnmarshalStrict(raw, manifest); err != nil {
		t.Fatal(err)
	}
	restored := false
	restore := func(ctx context.Context) error {
		_, err := bindings.Create(ctx, manifest.DeepCopy(), metav1.CreateOptions{})
		if apierrors.IsAlreadyExists(err) {
			var live *rbacv1.RoleBinding
			live, err = bindings.Get(ctx, manifest.Name, metav1.GetOptions{})
			if err == nil && (live.RoleRef != manifest.RoleRef || fmt.Sprint(live.Subjects) != fmt.Sprint(manifest.Subjects)) {
				err = errors.New("restored binding differs")
			}
		}
		record := map[string]any{"time": time.Now().UTC(), "error": fmt.Sprint(err)}
		line, encodeErr := json.Marshal(record)
		file, openErr := os.OpenFile(suite.Runtime.Artifact("rbac-restoration.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if openErr != nil {
			return errors.Join(err, encodeErr, openErr)
		}
		_, writeErr := file.Write(append(line, '\n'))
		return errors.Join(err, encodeErr, writeErr, file.Close())
	}
	writer := ledger(t)
	open := false
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if !restored {
			if err := restore(ctx); err != nil {
				t.Errorf("restore rolebinding: %v", err)
			}
		}
		if open {
			if err := writer.Close(ctx, "rbac-denial-window"); err != nil {
				t.Errorf("close ledger window: %v", err)
			}
		}
	}()
	if err := bindings.Delete(t.Context(), manifest.Name, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	rows := registryRows(t)
	t.Logf("registry-owned managed permissions %+v", rows)
	propagated := func(want bool) {
		t.Helper()
		if err := harnesskit.Poll(t.Context(), 30*time.Second, 2*time.Second, func(ctx context.Context) (bool, error) {
			for _, row := range rows {
				review, err := suite.Admin.Kube.AuthorizationV1().SubjectAccessReviews().Create(ctx, &authorizationv1.SubjectAccessReview{Spec: authorizationv1.SubjectAccessReviewSpec{
					User: harnesskit.ControllerUser, ResourceAttributes: &authorizationv1.ResourceAttributes{Verb: row.Verb, Group: row.Group, Resource: row.Resource, Namespace: row.Namespace},
				}}, metav1.CreateOptions{})
				if err != nil || review.Status.EvaluationError != "" || review.Status.Allowed != want {
					return false, fmt.Errorf("SAR %+v allowed=%v err=%v", row, review.Status.Allowed, err)
				}
			}
			return true, nil
		}); err != nil {
			t.Fatalf("propagation to allowed=%v: %v", want, err)
		}
	}
	propagated(false)
	opened := time.Now()
	if _, err := writer.Append(t.Context(), auditcompare.Expectation{
		ID: "rbac-denial-window", Kind: auditcompare.KindWindow, MatchType: auditcompare.MatchSSARDenial, Identity: harnesskit.ControllerUser,
		Verb: rows[0].Verb, APIGroup: rows[0].Group, Resource: rows[0].Resource, Namespace: rows[0].Namespace,
	}); err != nil {
		t.Fatal(err)
	}
	open = true
	f := newRun(t, "rbac-denial", unguard, true)
	verified := func(status apicommon.ConditionStatus, reason string) func(*validationv1alpha1.ValidationRun) bool {
		return func(r *validationv1alpha1.ValidationRun) bool {
			c, ok := condition(r, "PermissionsVerified")
			return ok && c.Status == status && c.Reason == reason
		}
	}
	blocked := waitRun(t, f, 30*time.Second, verified(apicommon.ConditionFalse, "RBACDenied"))
	denial, _ := condition(blocked, "PermissionsVerified")
	resource := rows[0].Resource
	if rows[0].Group != "" {
		resource += "." + rows[0].Group
	}
	if want := fmt.Sprintf("verb %q on resource %q in namespace %q", rows[0].Verb, resource, rows[0].Namespace); !strings.Contains(denial.Message, want) {
		t.Errorf("blocked message %q does not name %s", denial.Message, want)
	}
	if err := restore(t.Context()); err != nil {
		t.Fatal(err)
	}
	restored = true
	propagated(true)
	patch := fmt.Sprintf(`{"metadata":{"annotations":{"kimera.dev/kindharness-restore-trigger":%q}}}`, uuid(t))
	if err := suite.Admin.Client.Patch(t.Context(), f.run.DeepCopy(), client.RawPatch(types.MergePatchType, []byte(patch))); err != nil {
		t.Fatal(err)
	}
	waitRun(t, f, 30*time.Second, verified(apicommon.ConditionTrue, "PreflightAllowed"))
	if time.Since(opened) > 110*time.Second {
		t.Fatalf("row watchdog exceeded: %s", time.Since(opened))
	}
}
