//go:build kindharness

package behavioral

import (
	"testing"

	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

// §6.5 TestAdmissionExplicitDefaultFixtureControl over the checked-in artifacts; red until
// the generator renders the defaults explicitly.
func TestAdmissionExplicitDefaultFixtureControl(t *testing.T) {
	objects := must[[]*unstructuredObject](t)(harnesskit.ReadManifests(suite.Root + "/controller/config/admission"))
	for _, object := range objects {
		if object.GetKind() == "ValidatingAdmissionPolicy" {
			if err := harnesskit.CheckExplicitDefaults(object); err != nil {
				t.Error(err)
			}
		}
	}
}
