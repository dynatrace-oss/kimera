package probeexec

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

var digestOnly = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// DigestAllowlist trusts only digest-pinned references whose digest is on the list.
// The zero value and an empty list deny everything.
type DigestAllowlist struct {
	digests map[string]struct{}
}

// NewDigestAllowlist rejects any entry that is not a lowercase sha256:<64 hex> digest.
func NewDigestAllowlist(digests []string) (*DigestAllowlist, error) {
	set := make(map[string]struct{}, len(digests))
	for _, d := range digests {
		if !digestOnly.MatchString(d) {
			return nil, fmt.Errorf("allowlist digest %q: %w", d, ErrVerificationFailed)
		}
		set[d] = struct{}{}
	}
	return &DigestAllowlist{digests: set}, nil
}

// Verify implements ImageVerifier. It checks the pin, not a signature.
func (a *DigestAllowlist) Verify(_ context.Context, image string) error {
	if !digestPinned.MatchString(image) {
		if strings.Contains(image, "@") {
			return fmt.Errorf("image reference malformed: %w", ErrVerificationFailed)
		}
		return ErrTagOnlyImage
	}
	if a == nil {
		return fmt.Errorf("no allowlist: %w", ErrVerificationFailed)
	}
	digest := image[strings.LastIndex(image, "@")+1:]
	if _, ok := a.digests[digest]; !ok {
		return fmt.Errorf("digest %s not allowlisted: %w", digest, ErrVerificationFailed)
	}
	return nil
}
