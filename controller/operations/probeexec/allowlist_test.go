package probeexec

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestDigestAllowlistVerify(t *testing.T) {
	good := "sha256:" + strings.Repeat("a", 64)
	other := "sha256:" + strings.Repeat("b", 64)
	var nilList *DigestAllowlist
	empty, _ := NewDigestAllowlist(nil)
	list, err := NewDigestAllowlist([]string{good})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		v     *DigestAllowlist
		image string
		want  error
	}{
		{"allow", list, "registry.example/probe@" + good, nil},
		{"empty allowlist denies", empty, "registry.example/probe@" + good, ErrVerificationFailed},
		{"nil allowlist denies", nilList, "registry.example/probe@" + good, ErrVerificationFailed},
		{"digest not listed", list, "registry.example/probe@" + other, ErrVerificationFailed},
		{"tag only", list, "registry.example/probe:latest", ErrTagOnlyImage},
		{"empty reference", list, "", ErrTagOnlyImage},
		{"malformed digest", list, "registry.example/probe@sha256:abc", ErrVerificationFailed},
		{"uppercase digest", list, "registry.example/probe@sha256:" + strings.Repeat("A", 64), ErrVerificationFailed},
		{"missing repository", list, "@" + good, ErrVerificationFailed},
		{"whitespace", list, "registry.example/probe @" + good, ErrVerificationFailed},
		{"wrong algorithm", list, "registry.example/probe@sha512:" + strings.Repeat("a", 64), ErrVerificationFailed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.v.Verify(context.Background(), c.image)
			if !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

func TestNewDigestAllowlistRejectsMalformed(t *testing.T) {
	for _, bad := range []string{"", "sha256:abc", "latest", "sha256:" + strings.Repeat("G", 64)} {
		if _, err := NewDigestAllowlist([]string{bad}); !errors.Is(err, ErrVerificationFailed) {
			t.Fatalf("%q: got %v", bad, err)
		}
	}
}
