package runcontrol

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
)

const (
	quarantineTestNamespaceUID = "55555555-5555-4555-8555-555555555555"
	quarantineTestOtherNsUID   = "66666666-6666-4666-8666-666666666666"
	quarantineTestWorkloadUID  = "77777777-7777-4777-8777-777777777777"
)

func quarantineTestRun() *validationv1alpha1.ValidationRun {
	return &validationv1alpha1.ValidationRun{
		ObjectMeta: metav1.ObjectMeta{Name: "run-quarantine", UID: types.UID(lockTestRunUID)},
		Spec: validationv1alpha1.ValidationRunSpec{Target: validationv1alpha1.RunTarget{Namespaces: []validationv1alpha1.NamespaceTarget{
			{Name: "alpha", Workloads: []validationv1alpha1.WorkloadRef{{Kind: "Deployment", Name: "api", UID: quarantineTestWorkloadUID}}},
			{Name: "beta"},
		}}},
	}
}

func quarantineTestManaged() []operatorconfig.NamespaceIdentity {
	return []operatorconfig.NamespaceIdentity{{Name: "alpha", UID: quarantineTestNamespaceUID}, {Name: "beta", UID: quarantineTestOtherNsUID}}
}

func quarantineTestManager(t *testing.T, objects ...client.Object) (*TargetQuarantineManager, client.Client) {
	t.Helper()
	c := fake.NewClientBuilder().WithScheme(lockTestScheme(t)).WithObjects(objects...).Build()
	return NewTargetQuarantineManager(c, c), c
}

func TestQuarantineObjectsBuildExactMixedSet(t *testing.T) {
	objects, err := QuarantineObjects(quarantineTestRun(), quarantineTestManaged(), validationv1alpha1.QuarantineFailureForeignReplacement, "foreign replacement evidence")
	if err != nil {
		t.Fatal(err)
	}
	if len(objects) != 2 {
		t.Fatalf("object count %d, want two", len(objects))
	}
	byName := map[string]*validationv1alpha1.TargetQuarantine{}
	for _, object := range objects {
		byName[object.Name] = object
		if object.Spec.RunRef.UID != lockTestRunUID || object.Spec.FailureClass != validationv1alpha1.QuarantineFailureForeignReplacement {
			t.Fatalf("evidence identity wrong: %+v", object.Spec)
		}
	}
	workload := byName[WorkloadQuarantinePrefix+quarantineTestWorkloadUID]
	if workload == nil || workload.Spec.Target.Workload == nil || workload.Spec.Target.Workload.NamespaceUID != quarantineTestNamespaceUID {
		t.Fatalf("workload object wrong: %+v", workload)
	}
	namespace := byName[NamespaceQuarantinePrefix+quarantineTestOtherNsUID]
	if namespace == nil || namespace.Spec.Target.Namespace == nil || namespace.Spec.Target.Namespace.UID != quarantineTestOtherNsUID {
		t.Fatalf("namespace object wrong: %+v", namespace)
	}
}

func TestQuarantineBlocksExactAndCrossScopeTargets(t *testing.T) {
	workloadObject := &validationv1alpha1.TargetQuarantine{
		ObjectMeta: metav1.ObjectMeta{Name: WorkloadQuarantinePrefix + quarantineTestWorkloadUID},
		Spec: validationv1alpha1.TargetQuarantineSpec{Target: validationv1alpha1.QuarantineTarget{Workload: &validationv1alpha1.QuarantineWorkloadTarget{
			Kind: "Deployment", Name: "api", UID: quarantineTestWorkloadUID, Namespace: "alpha", NamespaceUID: quarantineTestNamespaceUID,
		}}},
	}
	manager, _ := quarantineTestManager(t, workloadObject)
	blocked, err := manager.Blocks(context.Background(), quarantineTestRun().Spec.Target, quarantineTestManaged())
	if err != nil || !blocked {
		t.Fatalf("exact workload block=%v err=%v", blocked, err)
	}
	blocked, err = manager.Blocks(context.Background(), validationv1alpha1.RunTarget{Namespaces: []validationv1alpha1.NamespaceTarget{{Name: "beta"}}}, quarantineTestManaged())
	if err != nil || blocked {
		t.Fatalf("unrelated namespace block=%v err=%v", blocked, err)
	}
}

func TestQuarantineNamespaceObjectBlocksWorkloadInside(t *testing.T) {
	object := &validationv1alpha1.TargetQuarantine{
		ObjectMeta: metav1.ObjectMeta{Name: NamespaceQuarantinePrefix + quarantineTestNamespaceUID},
		Spec: validationv1alpha1.TargetQuarantineSpec{Target: validationv1alpha1.QuarantineTarget{Namespace: &validationv1alpha1.QuarantineNamespaceTarget{
			Name: "alpha", UID: quarantineTestNamespaceUID,
		}}},
	}
	manager, _ := quarantineTestManager(t, object)
	blocked, err := manager.Blocks(context.Background(), validationv1alpha1.RunTarget{Namespaces: []validationv1alpha1.NamespaceTarget{{Name: "alpha", Workloads: []validationv1alpha1.WorkloadRef{{UID: quarantineTestWorkloadUID}}}}}, quarantineTestManaged())
	if err != nil || !blocked {
		t.Fatalf("namespace quarantine block=%v err=%v", blocked, err)
	}
}

func TestQuarantineEnsureCollisionPreservesFirstEvidence(t *testing.T) {
	run := quarantineTestRun()
	objects, err := QuarantineObjects(run, quarantineTestManaged(), validationv1alpha1.QuarantineFailureForeignReplacement, "new evidence")
	if err != nil {
		t.Fatal(err)
	}
	first := objects[0].DeepCopy()
	first.Spec.RunRef = validationv1alpha1.QuarantineRunRef{Name: "first-run", UID: lockTestOtherUID}
	first.Spec.Reason = "first evidence"
	manager, c := quarantineTestManager(t, first)
	if err := manager.Ensure(context.Background(), objects); err != nil {
		t.Fatal(err)
	}
	stored := &validationv1alpha1.TargetQuarantine{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: first.Name}, stored); err != nil {
		t.Fatal(err)
	}
	if stored.Spec.RunRef.UID != lockTestOtherUID || stored.Spec.Reason != "first evidence" {
		t.Fatalf("name collision replaced first evidence: %+v", stored.Spec)
	}
}

func TestQuarantineLiftOwnedOnly(t *testing.T) {
	run := quarantineTestRun()
	objects, err := QuarantineObjects(run, quarantineTestManaged(), validationv1alpha1.QuarantineFailureForeignReplacement, "owned evidence")
	if err != nil {
		t.Fatal(err)
	}
	foreign := objects[0].DeepCopy()
	foreign.Name = WorkloadQuarantinePrefix + "88888888-8888-4888-8888-888888888888"
	foreign.Spec.RunRef.UID = lockTestOtherUID
	manager, c := quarantineTestManager(t, objects[0], foreign)
	if err := manager.LiftOwned(context.Background(), run, quarantineTestManaged()); err != nil {
		t.Fatal(err)
	}
	probe := &validationv1alpha1.TargetQuarantine{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: objects[0].Name}, probe); err == nil {
		t.Fatal("owned quarantine was not lifted")
	}
	if err := c.Get(context.Background(), client.ObjectKey{Name: foreign.Name}, probe); err != nil {
		t.Fatalf("foreign quarantine was touched: %v", err)
	}
}
