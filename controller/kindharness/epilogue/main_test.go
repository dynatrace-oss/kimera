//go:build kindharness

package epilogue

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

var suite *harnesskit.Suite

// TestMain fails, never skips, until the behavioral phase marker exists.
func TestMain(m *testing.M) {
	opened, err := harnesskit.OpenSuite()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	state, err := opened.State()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if _, ok := state.Phases[harnesskit.PhaseBehavioralComplete]; !ok {
		fmt.Fprintln(os.Stderr, "behavioral phase not complete: run make test-kind, which marks it after a green behavioral package")
		os.Exit(1)
	}
	if _, err := opened.Runtime.SuiteDeadline(time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	suite = opened
	os.Exit(m.Run())
}
