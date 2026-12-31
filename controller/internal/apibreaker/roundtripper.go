package apibreaker

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

type RoundTripper struct {
	next    http.RoundTripper
	breaker *Breaker
	timeout time.Duration
}

func NewRoundTripper(next http.RoundTripper, breaker *Breaker, timeout time.Duration) *RoundTripper {
	if next == nil {
		next = http.DefaultTransport
	}
	return &RoundTripper{next: next, breaker: breaker, timeout: timeout}
}

func (rt *RoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	permit, err := rt.breaker.Admit()
	if err != nil {
		return nil, err
	}
	parent := request.Context()
	child := parent
	cancel := context.CancelFunc(func() {})
	var headerTimer *time.Timer
	switch {
	case rt.timeout <= 0:
	case isWatch(request):
		// A watch stream outlives any call timeout; the timeout bounds only the wait for headers.
		var cancelCause context.CancelCauseFunc
		child, cancelCause = context.WithCancelCause(parent)
		cancel = func() { cancelCause(context.Canceled) }
		headerTimer = time.AfterFunc(rt.timeout, func() { cancelCause(context.DeadlineExceeded) })
	default:
		child, cancel = context.WithTimeout(parent, rt.timeout)
	}
	response, roundTripErr := rt.next.RoundTrip(request.Clone(child))
	if headerTimer != nil {
		headerTimer.Stop()
	}
	if roundTripErr != nil || response == nil || response.Body == nil {
		rt.breaker.Complete(permit, classifyRoundTrip(response, roundTripErr, parent.Err(), context.Cause(child)))
		cancel()
		return response, roundTripErr
	}
	// Completion waits for body EOF or Close because RoundTrip returns after headers.
	response.Body = &breakerResponseBody{
		body: response.Body,
		complete: func(bodyErr error, eof bool) {
			// Complete before releasing the context so classification observes its pre-release state.
			rt.breaker.Complete(permit, classifyBodyOutcome(response, bodyErr, eof, parent.Err(), context.Cause(child)))
			cancel()
		},
	}
	return response, roundTripErr
}

func isWatch(request *http.Request) bool {
	watch := request.URL.Query().Get("watch")
	return watch == "true" || watch == "1"
}

type breakerResponseBody struct {
	body     io.ReadCloser
	once     sync.Once
	complete func(error, bool)
}

func (b *breakerResponseBody) Read(p []byte) (int, error) {
	n, err := b.body.Read(p)
	if err != nil {
		b.finish(err, errors.Is(err, io.EOF))
	}
	return n, err
}

func (b *breakerResponseBody) Close() error {
	err := b.body.Close()
	b.finish(err, false)
	return err
}

func (b *breakerResponseBody) finish(err error, eof bool) {
	b.once.Do(func() {
		b.complete(err, eof)
	})
}

func classifyBodyOutcome(response *http.Response, bodyErr error, eof bool, parentErr, childErr error) Outcome {
	if parentErr != nil {
		return OutcomeNeutral
	}
	if outcome := classifyStatus(response.StatusCode); outcome != OutcomeSuccess {
		return outcome
	}
	if bodyErr != nil && !errors.Is(bodyErr, io.EOF) {
		return classifyError(bodyErr, childErr)
	}
	if !eof && childErr == context.DeadlineExceeded {
		return OutcomeTrip
	}
	return OutcomeSuccess
}

func classifyRoundTrip(response *http.Response, err error, parentErr, childErr error) Outcome {
	if parentErr != nil {
		return OutcomeNeutral
	}
	if err != nil {
		return classifyError(err, childErr)
	}
	if response == nil {
		return OutcomeNeutral
	}
	return classifyStatus(response.StatusCode)
}

func classifyError(err error, childErr error) Outcome {
	if childErr == context.DeadlineExceeded || errors.Is(err, context.DeadlineExceeded) {
		return OutcomeTrip
	}
	if apierrors.IsInternalError(err) || apierrors.IsServiceUnavailable(err) || apierrors.IsServerTimeout(err) || apierrors.IsTimeout(err) || apierrors.IsTooManyRequests(err) {
		return OutcomeTrip
	}
	var networkError net.Error
	if errors.As(err, &networkError) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return OutcomeTrip
	}
	return OutcomeNeutral
}

func classifyStatus(status int) Outcome {
	if status == http.StatusTooManyRequests || status >= http.StatusInternalServerError {
		return OutcomeTrip
	}
	if status >= http.StatusBadRequest {
		return OutcomeNeutral
	}
	return OutcomeSuccess
}
