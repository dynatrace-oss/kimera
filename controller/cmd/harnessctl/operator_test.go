package main

import (
	"testing"

	"github.com/dynatrace-oss/kimera/controller/kindharness/credclosure"
)

func TestSelectOperatorImage(t *testing.T) {
	image, mode := selectOperatorImage("registry.test/operator@sha256:installed", "")
	if image != "registry.test/operator@sha256:installed" || mode != credclosure.HarnessBuild {
		t.Fatalf("default selection = %q %s", image, mode)
	}
	image, mode = selectOperatorImage("registry.test/operator@sha256:installed", "registry.test/operator@sha256:wrong")
	if image != "registry.test/operator@sha256:wrong" || mode != credclosure.ExternalUnproven {
		t.Fatalf("override selection = %q %s", image, mode)
	}
}
