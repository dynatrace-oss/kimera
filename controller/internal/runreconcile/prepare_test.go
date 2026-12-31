package runreconcile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
)

func preparationConfig() operatorconfig.Config {
	return operatorconfig.Config{
		OperatorNamespace: "kimera-system",
		ClusterUID:        approvalTestClusterUID,
		ManagedNamespaces: []operatorconfig.NamespaceIdentity{{Name: "unguard", UID: approvalTestNamespaceUID}},
		Ceilings: operatorconfig.Ceilings{
			Operations:       8,
			Mutations:        8,
			WallClockSeconds: 3600,
			Concurrency:      2,
		},
	}
}

func recipeV1() *validationv1alpha1.ValidationRecipe {
	return &validationv1alpha1.ValidationRecipe{
		ObjectMeta: metav1.ObjectMeta{Name: "recipe"},
		Spec: validationv1alpha1.ValidationRecipeSpec{
			Version:              "validation-recipe/v1",
			Preconditions:        []string{"workload_present", "namespace_exists"},
			TargetSelector:       validationv1alpha1.RecipeTargetSelector{Namespaces: []string{"unguard", "alpha"}},
			Risk:                 "read_only",
			TrustedOperation:     "assess_namespace",
			ExpectedSignals:      []string{"workload_observed", "namespace_assessed"},
			EvidenceRequirements: []string{"observation_reference"},
			Cleanup:              "none",
			RequiredCapabilities: []string{},
		},
	}
}

func environmentFacts() EnvironmentFacts {
	return EnvironmentFacts{
		ClusterUID: approvalTestClusterUID,
		Namespaces: []operatorconfig.NamespaceIdentity{{Name: "unguard", UID: approvalTestNamespaceUID}},
	}
}

func TestRecipeDocumentDigestMatchesCanonicalVector(t *testing.T) {
	recipe := recipeV1()
	canonical := `{"cleanup":"none","evidence_requirements":["observation_reference"],"expected_signals":["namespace_assessed","workload_observed"],"preconditions":["namespace_exists","workload_present"],"required_capabilities":[],"risk":"read_only","target_selector":{"namespaces":["alpha","unguard"]},"trusted_operation":"assess_namespace","version":"validation-recipe/v1"}`
	sum := sha256.Sum256([]byte(canonical))
	want := hex.EncodeToString(sum[:])
	got, err := runplan.RecipeDocumentDigest(recipe.Spec)
	if err != nil {
		t.Fatalf("digest recipe: %v", err)
	}
	if got != want {
		t.Fatalf("digest %s, want %s", got, want)
	}
	if recipe.Spec.Preconditions[0] != "workload_present" || recipe.Spec.TargetSelector.Namespaces[0] != "unguard" {
		t.Fatal("digest reconstruction mutated source ordering")
	}
}

func TestRecipeDocumentDigestV2UsesDocumentKeyMapping(t *testing.T) {
	recipe := recipeV1()
	recipe.Spec.Version = "validation-recipe/v2"
	recipe.Spec.TrustedOperation = ""
	recipe.Spec.Operations = []validationv1alpha1.RecipeOperation{{
		Type:       "restart_workload",
		Parameters: []apicommon.Parameter{{Name: "mode", Value: "rolling"}},
	}}
	recipe.Spec.Budgets = &validationv1alpha1.RecipeBudgets{Operations: 4, Mutations: 4, WallClockSeconds: 1800, Concurrency: 1}
	canonical := `{"budgets":{"concurrency":1,"mutations":4,"operations":4,"wall_clock_seconds":1800},"cleanup":"none","evidence_requirements":["observation_reference"],"expected_signals":["namespace_assessed","workload_observed"],"operations":[{"parameters":[{"name":"mode","value":"rolling"}],"type":"restart_workload"}],"preconditions":["namespace_exists","workload_present"],"required_capabilities":[],"risk":"read_only","target_selector":{"namespaces":["alpha","unguard"]},"version":"validation-recipe/v2"}`
	sum := sha256.Sum256([]byte(canonical))
	want := hex.EncodeToString(sum[:])
	got, err := runplan.RecipeDocumentDigest(recipe.Spec)
	if err != nil {
		t.Fatalf("digest recipe: %v", err)
	}
	if got != want {
		t.Fatalf("digest %s, want %s", got, want)
	}
}

func TestEnvironmentResolverVerifiesLiveIdentity(t *testing.T) {
	scheme := testScheme(t)
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	objects := []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID(approvalTestClusterUID)}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "unguard", UID: types.UID(approvalTestNamespaceUID)}},
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build()
	resolver := NewEnvironmentResolver(c, preparationConfig())
	facts, err := resolver.Resolve(context.Background(), []string{"unguard"})
	if err != nil {
		t.Fatalf("resolve environment: %v", err)
	}
	if facts.ClusterUID != approvalTestClusterUID || facts.Namespaces[0].UID != approvalTestNamespaceUID {
		t.Fatalf("unexpected facts %+v", facts)
	}
}

func TestEnvironmentResolverFailsClosedOnIdentityMismatch(t *testing.T) {
	scheme := testScheme(t)
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		target  string
		objects []client.Object
		want    string
	}{
		{
			name:   "cluster uid mismatch",
			target: "unguard",
			objects: []client.Object{
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID("99999999-9999-4999-8999-999999999999")}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "unguard", UID: types.UID(approvalTestNamespaceUID)}},
			},
			want: "ClusterIdentityMismatch",
		},
		{
			name:   "namespace uid mismatch",
			target: "unguard",
			objects: []client.Object{
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID(approvalTestClusterUID)}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "unguard", UID: types.UID("99999999-9999-4999-8999-999999999999")}},
			},
			want: "NamespaceIdentityMismatch",
		},
		{
			name:   "namespace missing",
			target: "unguard",
			objects: []client.Object{
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID(approvalTestClusterUID)}},
			},
			want: "NamespaceMissing",
		},
		{
			name:   "namespace unmanaged",
			target: "other",
			objects: []client.Object{
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID(approvalTestClusterUID)}},
			},
			want: "NamespaceNotManaged",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(tt.objects...).Build()
			resolver := NewEnvironmentResolver(c, preparationConfig())
			_, err := resolver.Resolve(context.Background(), []string{tt.target})
			var failure *validationFailure
			if !errors.As(err, &failure) || failure.Reason != tt.want {
				t.Fatalf("got %v, want validation reason %s", err, tt.want)
			}
		})
	}
}

type staticTypeSet map[string]bool

func (s staticTypeSet) Registered(operationType string) bool { return s[operationType] }

func TestValidateRunPreparationEnforcesDigestScopeBudgetRegistryAndReceiptBound(t *testing.T) {
	cfg := preparationConfig()
	catalog := fixtureCatalog(t)
	registered := staticTypeSet{"assess_namespace": true, "restart_workload": true}
	tests := []struct {
		name          string
		mutate        func(*validationv1alpha1.ValidationRun, *validationv1alpha1.ValidationRecipe)
		refreshDigest bool
		want          string
	}{
		{name: "valid", mutate: nil, want: ""},
		{name: "digest mismatch", mutate: func(run *validationv1alpha1.ValidationRun, _ *validationv1alpha1.ValidationRecipe) {
			run.Spec.RecipeDigest = "0000000000000000000000000000000000000000000000000000000000000000"
		}, want: "RecipeDigestMismatch"},
		{name: "selector mismatch", refreshDigest: true, mutate: func(_ *validationv1alpha1.ValidationRun, recipe *validationv1alpha1.ValidationRecipe) {
			recipe.Spec.TargetSelector.Namespaces = []string{"alpha"}
		}, want: "NamespaceNotEligible"},
		{name: "v1 workload target", mutate: func(run *validationv1alpha1.ValidationRun, _ *validationv1alpha1.ValidationRecipe) {
			run.Spec.Target.Namespaces[0].Workloads = []validationv1alpha1.WorkloadRef{{Kind: "Deployment", Name: "app", UID: approvalTestTargetUID}}
		}, want: "ScopeTargetMismatch"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			run := testRun("run")
			recipe := recipeV1()
			digest, err := runplan.RecipeDocumentDigest(recipe.Spec)
			if err != nil {
				t.Fatal(err)
			}
			run.Spec.RecipeDigest = digest
			if tt.mutate != nil {
				tt.mutate(run, recipe)
			}
			if tt.refreshDigest {
				digest, err = runplan.RecipeDocumentDigest(recipe.Spec)
				if err != nil {
					t.Fatal(err)
				}
				run.Spec.RecipeDigest = digest
			}
			_, err = validateRunPreparation(run, recipe, environmentFacts(), cfg, registered, catalog)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("valid preparation rejected: %v", err)
				}
				return
			}
			var failure *validationFailure
			if !errors.As(err, &failure) || failure.Reason != tt.want {
				t.Fatalf("got %v, want validation reason %s", err, tt.want)
			}
		})
	}
}

func TestValidateRunPreparationBudgetAndOperationBounds(t *testing.T) {
	cfg := preparationConfig()
	cfg.Ceilings.Operations = 64
	catalog := fixtureCatalog(t)
	registered := staticTypeSet{"assess_namespace": true}
	newV2 := func() (*validationv1alpha1.ValidationRun, *validationv1alpha1.ValidationRecipe) {
		run := testRun("run")
		recipe := recipeV1()
		recipe.Spec.Version = "validation-recipe/v2"
		recipe.Spec.TrustedOperation = ""
		recipe.Spec.Risk = "read_only"
		recipe.Spec.Operations = []validationv1alpha1.RecipeOperation{{Type: "assess_namespace", Parameters: []apicommon.Parameter{}}}
		recipe.Spec.Budgets = &validationv1alpha1.RecipeBudgets{Operations: 4, Mutations: 4, WallClockSeconds: 1800, Concurrency: 1}
		digest, err := runplan.RecipeDocumentDigest(recipe.Spec)
		if err != nil {
			t.Fatal(err)
		}
		run.Spec.RecipeDigest = digest
		return run, recipe
	}

	run, recipe := newV2()
	one := int32(2)
	run.Spec.Budget = &validationv1alpha1.RunBudget{Operations: &one}
	facts, err := validateRunPreparation(run, recipe, environmentFacts(), cfg, registered, catalog)
	if err != nil {
		t.Fatalf("valid v2 preparation rejected: %v", err)
	}
	if facts.Ceilings.Operations != 2 || facts.Ceilings.Mutations != 4 || facts.Ceilings.WallClockSeconds != 1800 || facts.Ceilings.Concurrency != 1 {
		t.Fatalf("effective ceilings %+v", facts.Ceilings)
	}

	run, recipe = newV2()
	run.Spec.Budget = &validationv1alpha1.RunBudget{Operations: &[]int32{5}[0]}
	_, err = validateRunPreparation(run, recipe, environmentFacts(), cfg, registered, catalog)
	var failure *validationFailure
	if !errors.As(err, &failure) || failure.Reason != "BudgetExceedsRecipe" {
		t.Fatalf("got %v, want budget denial", err)
	}

	for _, tc := range []struct {
		name      string
		count     int
		override  *int32
		wantError bool
	}{
		{name: "56 operations pass", count: 56},
		{name: "57 operations rejected", count: 57, wantError: true},
		{name: "57 operations rejected after lowering override resolution", count: 57, override: &[]int32{60}[0], wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run, recipe = newV2()
			recipe.Spec.Budgets.Operations = 64
			recipe.Spec.Operations = make([]validationv1alpha1.RecipeOperation, tc.count)
			for i := range recipe.Spec.Operations {
				recipe.Spec.Operations[i].Type = "assess_namespace"
				recipe.Spec.Operations[i].Parameters = []apicommon.Parameter{}
			}
			digest, err := runplan.RecipeDocumentDigest(recipe.Spec)
			if err != nil {
				t.Fatal(err)
			}
			run.Spec.RecipeDigest = digest
			run.Spec.Budget = nil
			if tc.override != nil {
				run.Spec.Budget = &validationv1alpha1.RunBudget{Operations: tc.override}
			}
			_, err = validateRunPreparation(run, recipe, environmentFacts(), cfg, registered, catalog)
			if !tc.wantError {
				if err != nil {
					t.Fatalf("%d operations rejected: %v", tc.count, err)
				}
				return
			}
			if !errors.As(err, &failure) || failure.Reason != "ReceiptsExceedResidualReserve" {
				t.Fatalf("got %v, want residual-reserve denial", err)
			}
		})
	}

	run, recipe = newV2()
	recipe.Spec.Budgets.Operations = 64
	recipe.Spec.Operations = make([]validationv1alpha1.RecipeOperation, 57)
	for i := range recipe.Spec.Operations {
		recipe.Spec.Operations[i].Type = "assess_namespace"
		recipe.Spec.Operations[i].Parameters = []apicommon.Parameter{}
	}
	digest, err := runplan.RecipeDocumentDigest(recipe.Spec)
	if err != nil {
		t.Fatal(err)
	}
	run.Spec.RecipeDigest = digest
	_, err = validateRunPreparation(run, recipe, environmentFacts(), cfg, staticTypeSet{}, catalog)
	if !errors.As(err, &failure) || failure.Reason != "ReceiptsExceedResidualReserve" {
		t.Fatalf("got %v, want residual-reserve denial before registry resolution", err)
	}

	run, recipe = newV2()
	_, err = validateRunPreparation(run, recipe, environmentFacts(), cfg, staticTypeSet{}, catalog)
	if !errors.As(err, &failure) || failure.Reason != "OperationTypeUnregistered" {
		t.Fatalf("got %v, want unregistered-operation denial", err)
	}
}

func TestPinnedTargetVerificationDetectsDrift(t *testing.T) {
	scheme := testScheme(t)
	if err := appsv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	deployment := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "unguard", UID: types.UID(approvalTestTargetUID)}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(deployment).Build()
	target := validationv1alpha1.RunTarget{Namespaces: []validationv1alpha1.NamespaceTarget{{
		Name:      "unguard",
		Workloads: []validationv1alpha1.WorkloadRef{{Kind: "Deployment", Name: "app", UID: approvalTestTargetUID}},
	}}}
	if err := VerifyPinnedTargets(context.Background(), c, target); err != nil {
		t.Fatalf("matching target rejected: %v", err)
	}

	target.Namespaces[0].Workloads[0].UID = "99999999-9999-4999-8999-999999999999"
	err := VerifyPinnedTargets(context.Background(), c, target)
	var failure *validationFailure
	if !errors.As(err, &failure) || failure.Reason != "TargetDrift" {
		t.Fatalf("got %v, want target drift", err)
	}
}

func TestSSARPreflightChecksExactRequirementsAndDeniesNegativeDecision(t *testing.T) {
	scheme := testScheme(t)
	if err := authorizationv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	var seen []authorizationv1.ResourceAttributes
	c := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			review := obj.(*authorizationv1.SelfSubjectAccessReview)
			seen = append(seen, *review.Spec.ResourceAttributes)
			review.Status.Allowed = true
			return nil
		},
	}).Build()
	preflight := NewSSARPreflight(c)
	requirements := []AccessRequirement{{Group: "batch", Resource: "jobs", Verb: "create", Namespace: "unguard", Name: "job-name"}}
	if err := preflight.Check(context.Background(), requirements); err != nil {
		t.Fatalf("allowed preflight rejected: %v", err)
	}
	if len(seen) != 1 || seen[0].Group != "batch" || seen[0].Resource != "jobs" || seen[0].Verb != "create" || seen[0].Namespace != "unguard" || seen[0].Name != "job-name" {
		t.Fatalf("SSAR did not carry exact requirement: %+v", seen)
	}

	denied := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			review := obj.(*authorizationv1.SelfSubjectAccessReview)
			review.Status.Denied = true
			return nil
		},
	}).Build()
	preflight = NewSSARPreflight(denied)
	if err := preflight.Check(context.Background(), requirements); !errors.Is(err, ErrPreflightDenied) {
		t.Fatalf("got %v, want preflight denial", err)
	}
}

func TestPreflightDenialCarriesExactFailedRequirement(t *testing.T) {
	scheme := testScheme(t)
	c := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			return nil
		},
	}).Build()
	preflight := NewSSARPreflight(c)
	requirements := []AccessRequirement{{Group: "batch", Resource: "jobs", Verb: "create", Namespace: "unguard"}}
	err := preflight.Check(context.Background(), requirements)
	if !errors.Is(err, ErrPreflightDenied) {
		t.Fatalf("got %v, want preflight denial", err)
	}
	var denial *PreflightDenial
	if !errors.As(err, &denial) {
		t.Fatalf("denial is not typed: %v", err)
	}
	if denial.Requirement != requirements[0] {
		t.Fatalf("typed denial carries %+v, want %+v", denial.Requirement, requirements[0])
	}
}

func TestPreflightDenialConditionMessageNamesExactRequirement(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhasePreparing, "op_a")
	denyClient := interceptor.NewClient(h.client.(client.WithWatch), interceptor.Funcs{
		Create: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*authorizationv1.SelfSubjectAccessReview); ok {
				return nil
			}
			return underlying.Create(ctx, obj, opts...)
		},
	})
	h.reconciler.preflight = NewSSARPreflight(denyClient)
	reconcileOnce(t, h)
	run := storedRun(t, h)
	condition, ok := getCondition(&run.Status, ConditionPermissionsVerified)
	if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "RBACDenied" {
		t.Fatalf("blocked condition missing: %+v", run.Status.Conditions)
	}
	for _, want := range []string{"list", "pods", "unguard"} {
		if !strings.Contains(condition.Message, want) {
			t.Fatalf("condition message %q missing exact requirement fragment %q", condition.Message, want)
		}
	}
}
