package runexec

import (
	"testing"

	"k8s.io/client-go/kubernetes/fake"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/dynatrace-oss/kimera/controller/operations/binding"
)

func TestClosedProductionRegistryComposition(t *testing.T) {
	production, err := binding.NewProduction(fake.NewClientset())
	if err != nil {
		t.Fatalf("construct production binding: %v", err)
	}
	registry, err := NewClosedRegistry(production, fakeclient.NewClientBuilder().Build(), "kimera-system")
	if err != nil {
		t.Fatalf("construct closed registry: %v", err)
	}
	// Exactly the three immutable entries resolve as adapted executors — no empty
	// production-registry shortcut and no fourth executor.
	for _, operationType := range []string{"assess_namespace", "permission_probe", "admission_dry_run"} {
		executor, err := registry.Resolve(operationType)
		if err != nil {
			t.Fatalf("resolve %q: %v", operationType, err)
		}
		if executor == nil {
			t.Fatalf("executor for %q is nil", operationType)
		}
	}
	if _, err := registry.Resolve("nonexistent_operation"); err == nil {
		t.Fatal("unknown operation type resolved in the production registry")
	}
	if registry.Registered("production_smoke") {
		t.Fatal("unregistered smoke type present in the production registry")
	}
}

func TestClosedRegistryRejectsNilOperation(t *testing.T) {
	if _, err := NewRegistry(map[string]Executor{"": nil}); err == nil {
		t.Fatal("empty-type nil executor accepted")
	}
}
