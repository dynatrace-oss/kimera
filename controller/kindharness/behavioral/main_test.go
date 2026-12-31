//go:build kindharness

package behavioral

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

var suite *harnesskit.Suite

func TestMain(m *testing.M) {
	opened, err := harnesskit.OpenSuite()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if _, err := opened.Runtime.SuiteDeadline(time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	suite = opened
	os.Exit(m.Run())
}
