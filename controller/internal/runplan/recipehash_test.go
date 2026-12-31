package runplan

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/recipe"
)

func windowSpec(window *metav1.Duration) validationv1alpha1.ValidationRecipeSpec {
	return validationv1alpha1.ValidationRecipeSpec{
		Version:              "validation-recipe/v1",
		Preconditions:        []string{"namespace_exists"},
		TargetSelector:       validationv1alpha1.RecipeTargetSelector{Namespaces: []string{"audit-west", "audit-east"}},
		Risk:                 "read_only",
		TrustedOperation:     "assess_namespace",
		ExpectedSignals:      []string{"namespace_assessed"},
		EvidenceRequirements: []string{"observation_reference"},
		Cleanup:              "none",
		RequiredCapabilities: []string{"entity_topology"},
		ObservationWindow:    window,
	}
}

func TestRecipeDigestObservationWindowDistinct(t *testing.T) {
	absent, err := RecipeDocumentDigest(windowSpec(nil))
	if err != nil {
		t.Fatal(err)
	}
	thirty, err := RecipeDocumentDigest(windowSpec(&metav1.Duration{Duration: 30 * time.Minute}))
	if err != nil {
		t.Fatal(err)
	}
	if thirty == absent {
		t.Fatal("recipes differing only in observationWindow presence share one digest")
	}
	hour, err := RecipeDocumentDigest(windowSpec(&metav1.Duration{Duration: time.Hour}))
	if err != nil {
		t.Fatal(err)
	}
	if hour == thirty {
		t.Fatal("recipes differing only in observationWindow value share one digest")
	}
}

func TestRecipeDigestCrossPathParity(t *testing.T) {
	raw, err := os.ReadFile("../../recipe/testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var suite struct {
		Vectors []struct {
			Recipe json.RawMessage `json:"recipe"`
			Plan   json.RawMessage `json:"plan"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &suite); err != nil {
		t.Fatal(err)
	}
	if len(suite.Vectors) == 0 {
		t.Fatal("reference vectors missing")
	}
	vector := suite.Vectors[0]

	withWindow := func(spelling string) []byte {
		var document map[string]any
		if err := json.Unmarshal(vector.Recipe, &document); err != nil {
			t.Fatal(err)
		}
		document["observation_window"] = spelling
		encoded, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}

	external, err := recipe.Validate(withWindow("90m"), vector.Plan)
	if err != nil {
		t.Fatalf("external contract validation: %v", err)
	}
	crdDigest, err := RecipeDocumentDigest(windowSpec(&metav1.Duration{Duration: 90 * time.Minute}))
	if err != nil {
		t.Fatal(err)
	}
	if crdDigest != external.Recipe {
		t.Fatalf("CRD reconstruction digest %s diverges from external contract digest %s", crdDigest, external.Recipe)
	}

	equivalent, err := recipe.Validate(withWindow("1h30m"), vector.Plan)
	if err != nil {
		t.Fatalf("equivalent spelling validation: %v", err)
	}
	if equivalent.Recipe != external.Recipe {
		t.Fatal("equivalent external spellings diverge in the canonical digest")
	}

	absentExternal, err := recipe.Validate(vector.Recipe, vector.Plan)
	if err != nil {
		t.Fatal(err)
	}
	absentCRD, err := RecipeDocumentDigest(windowSpec(nil))
	if err != nil {
		t.Fatal(err)
	}
	if absentCRD != absentExternal.Recipe {
		t.Fatalf("no-window parity broken: CRD %s external %s", absentCRD, absentExternal.Recipe)
	}
}
