package probeexec

import (
	"context"
	"errors"
	"fmt"
)

// ProbeRequest is the opaque request handed to a runner. Payload is the encoded probe request.
type ProbeRequest struct {
	Image   string
	Payload []byte
}

// ProbeRunner executes one probe and returns the opaque response bytes.
type ProbeRunner interface {
	Run(ctx context.Context, req ProbeRequest) ([]byte, error)
}

// Execute runs the probe only when the image is digest-pinned and verified. Any other
// input fails closed before the runner is called.
func Execute(ctx context.Context, v ImageVerifier, r ProbeRunner, req ProbeRequest) ([]byte, error) {
	if v == nil {
		return nil, ErrNilVerifier
	}
	if r == nil {
		return nil, errors.New("no probe runner configured")
	}
	if !digestPinned.MatchString(req.Image) {
		return nil, ErrTagOnlyImage
	}
	if err := v.Verify(ctx, req.Image); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrVerificationFailed, err)
	}
	return r.Run(ctx, req)
}
