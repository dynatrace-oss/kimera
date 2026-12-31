package probeexec

import (
	"context"
	"errors"
	"regexp"
)

// Fail-closed sentinels. A probe image must be digest-pinned and verified before any run.
var (
	ErrNilVerifier        = errors.New("no image verifier configured")
	ErrTagOnlyImage       = errors.New("probe image is not digest-pinned")
	ErrVerificationFailed = errors.New("probe image verification failed")
)

var digestPinned = regexp.MustCompile(`^[^@\s]+@sha256:[0-9a-f]{64}$`)

// ImageVerifier returns nil only when the image reference is trusted.
type ImageVerifier interface {
	Verify(ctx context.Context, image string) error
}
