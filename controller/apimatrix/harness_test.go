//go:build envtest

package apimatrix

import (
	"testing"

	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
)

// Thin aliases over the shared harness in controller/internal/testenv. The fixture
// vocabulary (policy objects, kind factories) stays in this package; the provisioning,
// startup and caller machinery is shared with every envtest suite.

const (
	strictQuery   = "?fieldValidation=Strict&fieldManager=fixture"
	jsonType      = "application/json"
	policyName    = "lifecycle-api-strict.validation.kimera.dev"
	policyMessage = "Lifecycle API writes require fieldValidation=Strict"
	namespace     = "kimera-system"
)

// matrixVersions are the control-plane minors under test: the newest tested minor and the
// floor minor. Assets missing for either are a hard failure, never a skip.
var matrixVersions = testenv.Versions

type obj = testenv.Obj
type reply = testenv.Reply
type caller = testenv.Caller

func check(t *testing.T, err error)                   { testenv.Check(t, err) }
func repoRoot(t *testing.T) string                    { return testenv.RepoRoot(t) }
func cloneObj(in obj) obj                             { return testenv.CloneObj(in) }
func hex64(c byte) string                             { return testenv.Hex64(c) }
func apiClient(t *testing.T, cfg *rest.Config) caller { return testenv.APIClient(t, cfg) }

func startAPI(t *testing.T, version string) (*envtest.Environment, caller) {
	t.Helper()
	return testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
}
