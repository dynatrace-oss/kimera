package probeexec

import (
	"context"
	"errors"
	"strings"
	"testing"
)

var digestImage = "registry.example/probe@sha256:" + strings.Repeat("a", 64)

type fakeVerifier struct {
	err error
}

func (f fakeVerifier) Verify(_ context.Context, _ string) error { return f.err }

type fakeRunner struct {
	calls int
	resp  []byte
}

func (f *fakeRunner) Run(_ context.Context, _ ProbeRequest) ([]byte, error) {
	f.calls++
	return f.resp, nil
}

func TestTagOnlyImageRejected(t *testing.T) {
	for _, image := range []string{
		"registry.example/probe:v1",
		"registry.example/probe:latest",
		"registry.example/probe",
		"registry.example/probe@sha256:short",
	} {
		t.Run(image, func(t *testing.T) {
			r := &fakeRunner{resp: []byte("ok")}
			_, err := Execute(context.Background(), fakeVerifier{}, r, ProbeRequest{Image: image})
			if !errors.Is(err, ErrTagOnlyImage) {
				t.Fatalf("err = %v, want ErrTagOnlyImage", err)
			}
			if r.calls != 0 {
				t.Fatalf("runner calls = %d, want 0", r.calls)
			}
		})
	}
}

func TestNilVerifierFailsClosed(t *testing.T) {
	r := &fakeRunner{resp: []byte("ok")}
	_, err := Execute(context.Background(), nil, r, ProbeRequest{Image: digestImage})
	if !errors.Is(err, ErrNilVerifier) {
		t.Fatalf("err = %v, want ErrNilVerifier", err)
	}
	if r.calls != 0 {
		t.Fatalf("runner calls = %d, want 0", r.calls)
	}
}

func TestUnverifiedImageNeverCreatesJob(t *testing.T) {
	r := &fakeRunner{resp: []byte("ok")}
	v := fakeVerifier{err: errors.New("signature mismatch")}
	_, err := Execute(context.Background(), v, r, ProbeRequest{Image: digestImage})
	if !errors.Is(err, ErrVerificationFailed) {
		t.Fatalf("err = %v, want ErrVerificationFailed", err)
	}
	if r.calls != 0 {
		t.Fatalf("runner calls = %d, want 0", r.calls)
	}
}

func TestVerifiedDigestImageRuns(t *testing.T) {
	r := &fakeRunner{resp: []byte("result")}
	got, err := Execute(context.Background(), fakeVerifier{}, r, ProbeRequest{Image: digestImage})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if r.calls != 1 {
		t.Fatalf("runner calls = %d, want 1", r.calls)
	}
	if string(got) != "result" {
		t.Fatalf("response = %q, want %q", got, "result")
	}
}
