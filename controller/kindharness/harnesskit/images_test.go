package harnesskit

import "testing"

const listing = `REF                                        TYPE                                       DIGEST                                                                  SIZE    PLATFORMS   LABELS
docker.io/library/kimera-kind-probe:abc    application/vnd.oci.image.index.v1+json    sha256:1111111111111111111111111111111111111111111111111111111111111111 1.0 MiB linux/arm64 io.cri-containerd.image=managed
import-2026-01-01@sha256:2222222222222222222222222222222222222222222222222222222222222222 application/vnd.oci.image.manifest.v1+json sha256:2222222222222222222222222222222222222222222222222222222222222222 1.0 MiB linux/arm64 -
`

func TestImageDigestSelection(t *testing.T) {
	got, err := SelectDigest([]byte(listing), "docker.io/library/kimera-kind-probe:abc")
	if err != nil || got != "sha256:1111111111111111111111111111111111111111111111111111111111111111" {
		t.Fatalf("got %q %v", got, err)
	}
	if _, err := SelectDigest([]byte(listing), "docker.io/library/absent:abc"); err == nil {
		t.Fatal("missing reference accepted")
	}
	duplicate := listing + "docker.io/library/kimera-kind-probe:abc x sha256:3333 1 linux -\n"
	if _, err := SelectDigest([]byte(duplicate), "docker.io/library/kimera-kind-probe:abc"); err == nil {
		t.Fatal("duplicate rows accepted")
	}
}

func TestPostTagInvariant(t *testing.T) {
	ref := "docker.io/library/kimera-kind-probe@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	good := listing + ref + " x sha256:1111111111111111111111111111111111111111111111111111111111111111 1 linux -\n"
	if err := VerifyDigestRef([]byte(good), ref); err != nil {
		t.Fatal(err)
	}
	wrong := listing + ref + " x sha256:2222222222222222222222222222222222222222222222222222222222222222 1 linux -\n"
	if err := VerifyDigestRef([]byte(wrong), ref); err == nil {
		t.Fatal("wrong target digest accepted")
	}
	if err := VerifyDigestRef([]byte(listing), ref); err == nil {
		t.Fatal("missing digest reference accepted")
	}
}
