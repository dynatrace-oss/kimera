package binding

import (
	"slices"
	"testing"

	"k8s.io/client-go/kubernetes/fake"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/dynatrace-oss/kimera/controller/operations"
	"github.com/dynatrace-oss/kimera/controller/operations/handlers"
)

func TestExactBindingConstruction(t *testing.T) {
	registry, err := New(fake.NewClientset(), handlers.Table())
	if err != nil {
		t.Fatalf("construct: %v", err)
	}
	types := registry.OperationTypes()
	want := []string{"admission_dry_run", "assess_namespace", "host_namespace_assessment", "limits_assessment", "permission_probe"}
	if !slices.Equal(types, want) {
		t.Fatalf("operation types %v, want exactly %v", types, want)
	}
	// Exact correspondence between the five immutable entries and concrete handlers.
	expectations := map[string]any{
		"assess_namespace":          &handlers.AssessNamespaceHandler{},
		"permission_probe":          &handlers.PermissionProbeHandler{},
		"admission_dry_run":         &handlers.AdmissionDryRunHandler{},
		"limits_assessment":         &handlers.LimitsAssessmentHandler{},
		"host_namespace_assessment": &handlers.HostNamespaceAssessmentHandler{},
	}
	for operationType, wantType := range expectations {
		handler, ok := registry.Handler(operationType)
		if !ok {
			t.Fatalf("handler for %q absent", operationType)
		}
		switch wantType.(type) {
		case *handlers.AssessNamespaceHandler:
			if _, ok := handler.(*handlers.AssessNamespaceHandler); !ok {
				t.Fatalf("%q bound to %T", operationType, handler)
			}
		case *handlers.PermissionProbeHandler:
			if _, ok := handler.(*handlers.PermissionProbeHandler); !ok {
				t.Fatalf("%q bound to %T", operationType, handler)
			}
		case *handlers.AdmissionDryRunHandler:
			if _, ok := handler.(*handlers.AdmissionDryRunHandler); !ok {
				t.Fatalf("%q bound to %T", operationType, handler)
			}
		case *handlers.LimitsAssessmentHandler:
			if _, ok := handler.(*handlers.LimitsAssessmentHandler); !ok {
				t.Fatalf("%q bound to %T", operationType, handler)
			}
		case *handlers.HostNamespaceAssessmentHandler:
			if _, ok := handler.(*handlers.HostNamespaceAssessmentHandler); !ok {
				t.Fatalf("%q bound to %T", operationType, handler)
			}
		}
		entry, ok := registry.Entry(operationType)
		if !ok || entry.OperationType != operationType {
			t.Fatalf("entry for %q absent or mismatched", operationType)
		}
	}
}

func TestMissingHandlerRejected(t *testing.T) {
	table := handlers.Table()
	reduced := slices.DeleteFunc(slices.Clone(table), func(factory handlers.Factory) bool {
		return factory.OperationType == "permission_probe"
	})
	if _, err := New(fake.NewClientset(), reduced); err == nil {
		t.Fatal("binding accepted a table missing the permission_probe handler")
	}
}

func TestExtraHandlerRejected(t *testing.T) {
	table := append(slices.Clone(handlers.Table()), handlers.Factory{
		OperationType: "shell_escape",
		New:           handlers.Table()[0].New,
	})
	if _, err := New(fake.NewClientset(), table); err == nil {
		t.Fatal("binding accepted a handler for an unregistered operation type")
	}
}

func TestDuplicateRegistrationRejected(t *testing.T) {
	table := append(slices.Clone(handlers.Table()), handlers.Table()[0])
	if _, err := New(fake.NewClientset(), table); err == nil {
		t.Fatal("binding accepted a duplicate registration")
	}
}

func TestImmutableConstruction(t *testing.T) {
	table := handlers.Table()
	registry, err := New(fake.NewClientset(), table)
	if err != nil {
		t.Fatalf("construct: %v", err)
	}
	// Mutating the caller's table after construction never reaches the registry.
	table[0].OperationType = "corrupted"
	table[1].New = nil
	if _, ok := registry.Handler("assess_namespace"); !ok {
		t.Fatal("registry corrupted through the caller's table slice")
	}
	if _, ok := registry.Handler("corrupted"); ok {
		t.Fatal("corrupted type resolvable")
	}
	// Handler identity is fixed: repeated lookups return the same constructed instance.
	first, _ := registry.Handler("assess_namespace")
	second, _ := registry.Handler("assess_namespace")
	if first != second {
		t.Fatal("handler reconstruction on lookup — construction is not immutable")
	}
}

func TestUnknownLookupClosed(t *testing.T) {
	registry, err := New(fake.NewClientset(), handlers.Table())
	if err != nil {
		t.Fatalf("construct: %v", err)
	}
	if _, ok := registry.Handler("nonexistent_operation"); ok {
		t.Fatal("unregistered operation type resolved")
	}
	if _, ok := registry.Entry("nonexistent_operation"); ok {
		t.Fatal("unregistered entry resolved")
	}
}

func TestTableCoversEmbeddedRegistry(t *testing.T) {
	// The factory table and the embedded document correspond exactly: neither side may
	// drift without construction failing.
	document, err := operations.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	if len(document.Entries) != 5 {
		t.Fatalf("embedded registry carries %d entries, want exactly 5", len(document.Entries))
	}
	if len(handlers.Table()) != len(document.Entries) {
		t.Fatalf("table carries %d factories for %d entries", len(handlers.Table()), len(document.Entries))
	}
}

func TestNewProductionSurface(t *testing.T) {
	production, err := NewProduction(fake.NewClientset())
	if err != nil {
		t.Fatalf("construct production: %v", err)
	}
	// The immutable metadata catalog derives from the same embedded registry bytes.
	document, err := operations.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	catalog := production.Catalog()
	if catalog == nil {
		t.Fatal("production carries no metadata catalog")
	}
	if len(catalog.Entries) != len(document.Entries) {
		t.Fatalf("catalog carries %d entries, embedded carries %d", len(catalog.Entries), len(document.Entries))
	}
	// The exact handler map binds every immutable entry.
	for _, entry := range document.Entries {
		if _, ok := production.Handler(entry.OperationType); !ok {
			t.Fatalf("production handler map misses %q", entry.OperationType)
		}
		if _, ok := production.Entry(entry.OperationType); !ok {
			t.Fatalf("production catalog lookup misses %q", entry.OperationType)
		}
	}
	// The output-backed evidence-evaluator factory is part of the production surface.
	fakeClient := fakeclient.NewClientBuilder().Build()
	if evaluator := production.NewEvidenceEvaluator(fakeClient, "kimera-system"); evaluator == nil {
		t.Fatal("production evidence-evaluator factory returned nil")
	}
}
