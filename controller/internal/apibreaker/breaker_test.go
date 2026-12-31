package apibreaker

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

type manualClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *manualClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *manualClock) Advance(delta time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(delta)
}

type scriptedTransport struct {
	mu    sync.Mutex
	calls int
	fn    func(*http.Request) (*http.Response, error)
}

func (s *scriptedTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	s.mu.Lock()
	s.calls++
	fn := s.fn
	s.mu.Unlock()
	return fn(request)
}

func (s *scriptedTransport) set(fn func(*http.Request) (*http.Response, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fn = fn
}

func (s *scriptedTransport) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func response(request *http.Request, status int) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}")), Request: request}
}

func requestWithContext(t *testing.T, ctx context.Context) *http.Request {
	t.Helper()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://kubernetes.example/api", nil)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func gaugeValue(t *testing.T, gauge *prometheus.GaugeVec, label string) float64 {
	t.Helper()
	collector, err := gauge.GetMetricWithLabelValues(label)
	if err != nil {
		t.Fatal(err)
	}
	metric := &dto.Metric{}
	if err := collector.Write(metric); err != nil {
		t.Fatal(err)
	}
	return metric.GetGauge().GetValue()
}

func newObservedBreaker(t *testing.T, threshold int, openDuration time.Duration, clock *manualClock) (*Breaker, *Metrics, *[]State) {
	t.Helper()
	breaker := NewBreaker("kubernetes-api", Settings{FailureThreshold: threshold, OpenDuration: openDuration, HalfOpenProbes: 1}, clock.Now)
	metrics := NewMetrics(prometheus.NewRegistry())
	transitions := &[]State{}
	breaker.SetObserver(func(name string, state State) {
		if name != "kubernetes-api" {
			t.Errorf("observer breaker name %q", name)
		}
		*transitions = append(*transitions, state)
		metrics.Observe(name, state)
	})
	return breaker, metrics, transitions
}

func TestBreakerTransportFailuresOpenAndFailFast(t *testing.T) {
	clock := &manualClock{now: time.Now()}
	breaker, metrics, transitions := newObservedBreaker(t, 3, time.Minute, clock)
	networkFailure := &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}
	transport := &scriptedTransport{fn: func(request *http.Request) (*http.Response, error) {
		return nil, networkFailure
	}}
	rt := NewRoundTripper(transport, breaker, 50*time.Millisecond)
	for range 3 {
		_, err := rt.RoundTrip(requestWithContext(t, context.Background()))
		if !errors.Is(err, networkFailure) {
			t.Fatalf("trip error %v", err)
		}
	}
	if state := breaker.State(); state != StateOpen {
		t.Fatalf("breaker state %s, want open", state)
	}
	started := time.Now()
	_, err := rt.RoundTrip(requestWithContext(t, context.Background()))
	if !errors.Is(err, ErrOpen) {
		t.Fatalf("open breaker error %v, want ErrOpen", err)
	}
	if elapsed := time.Since(started); elapsed > 20*time.Millisecond {
		t.Fatalf("open breaker call occupied %s", elapsed)
	}
	if calls := transport.callCount(); calls != 3 {
		t.Fatalf("open breaker admitted dependency calls: %d", calls)
	}
	if len(*transitions) == 0 || (*transitions)[len(*transitions)-1] != StateOpen {
		t.Fatalf("open transition not observed: %+v", *transitions)
	}
	if value := gaugeValue(t, metrics.State, "kubernetes-api"); value != 1 {
		t.Fatalf("open metric value %v, want 1", value)
	}
}

func TestBreakerHalfOpenProbeClosesAfterRecovery(t *testing.T) {
	clock := &manualClock{now: time.Now()}
	breaker, _, _ := newObservedBreaker(t, 1, 30*time.Second, clock)
	transport := &scriptedTransport{fn: func(request *http.Request) (*http.Response, error) {
		return nil, &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}
	}}
	rt := NewRoundTripper(transport, breaker, 50*time.Millisecond)
	_, _ = rt.RoundTrip(requestWithContext(t, context.Background()))
	if breaker.State() != StateOpen {
		t.Fatalf("breaker state %s, want open", breaker.State())
	}
	clock.Advance(31 * time.Second)
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	transport.set(func(request *http.Request) (*http.Response, error) {
		once.Do(func() { close(started) })
		<-release
		return response(request, http.StatusOK), nil
	})
	probeResult := make(chan error, 1)
	go func() {
		probe, err := rt.RoundTrip(requestWithContext(t, context.Background()))
		if probe != nil && probe.Body != nil {
			_, _ = io.ReadAll(probe.Body)
			_ = probe.Body.Close()
		}
		probeResult <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("half-open probe did not enter the dependency transport")
	}
	_, err := rt.RoundTrip(requestWithContext(t, context.Background()))
	if !errors.Is(err, ErrOpen) {
		t.Fatalf("concurrent half-open call error %v, want fast failure", err)
	}
	if calls := transport.callCount(); calls != 2 {
		t.Fatalf("half-open admitted %d dependency calls, want original failure plus one probe", calls)
	}
	close(release)
	if err := <-probeResult; err != nil {
		t.Fatalf("half-open probe error %v", err)
	}
	if state := breaker.State(); state != StateClosed {
		t.Fatalf("breaker state %s, want closed", state)
	}
	probe, err := rt.RoundTrip(requestWithContext(t, context.Background()))
	if err != nil {
		t.Fatalf("closed breaker call error %v", err)
	}
	_ = probe.Body.Close()
}

func TestBreakerSlowResponseBodyReadsToEOF(t *testing.T) {
	chunk := strings.Repeat("x", 512)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusOK)
		if flusher, ok := writer.(http.Flusher); ok {
			flusher.Flush()
		}
		for range 8 {
			if _, err := writer.Write([]byte(chunk)); err != nil {
				return
			}
			if flusher, ok := writer.(http.Flusher); ok {
				flusher.Flush()
			}
			time.Sleep(2 * time.Millisecond)
		}
	}))
	defer server.Close()
	clock := &manualClock{now: time.Now()}
	breaker, _, _ := newObservedBreaker(t, 1, time.Minute, clock)
	rt := NewRoundTripper(http.DefaultTransport, breaker, time.Second)
	request, err := http.NewRequest(http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := rt.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("slow response body read: %v", err)
	}
	if len(body) != 8*512 {
		t.Fatalf("slow response body length %d, want %d", len(body), 8*512)
	}
}

func startHeaderOnlyServer(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusOK)
		if flusher, ok := writer.(http.Flusher); ok {
			flusher.Flush()
		}
		<-request.Context().Done()
	}))
	t.Cleanup(server.Close)
	return server
}

func TestBreakerHungResponseBodyTimesOutAndTrips(t *testing.T) {
	server := startHeaderOnlyServer(t)
	clock := &manualClock{now: time.Now()}
	breaker, _, _ := newObservedBreaker(t, 1, time.Minute, clock)
	rt := NewRoundTripper(http.DefaultTransport, breaker, 25*time.Millisecond)
	request, err := http.NewRequest(http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := rt.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	_, err = response.Body.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("hung response body read returned nil error")
	}
	if state := breaker.State(); state != StateOpen {
		t.Fatalf("body timeout state %s, want open", state)
	}
}

func TestBreakerCallerCancellationDuringBodyReadNeverTrips(t *testing.T) {
	server := startHeaderOnlyServer(t)
	clock := &manualClock{now: time.Now()}
	breaker, _, _ := newObservedBreaker(t, 1, time.Minute, clock)
	rt := NewRoundTripper(http.DefaultTransport, breaker, time.Hour)
	caller, cancel := context.WithCancel(context.Background())
	request, err := http.NewRequestWithContext(caller, http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := rt.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	cancel()
	_, err = response.Body.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("caller-cancelled response body read returned nil error")
	}
	if state := breaker.State(); state != StateClosed {
		t.Fatalf("caller body cancellation state %s, want closed", state)
	}
}

type readErrorBody struct {
	err error
}

func (b *readErrorBody) Read([]byte) (int, error) {
	return 0, b.err
}

func (b *readErrorBody) Close() error {
	return nil
}

func TestBreakerTruncatedResponseBodyTripsAsDependencyFailure(t *testing.T) {
	clock := &manualClock{now: time.Now()}
	breaker, _, _ := newObservedBreaker(t, 1, time.Minute, clock)
	transport := &scriptedTransport{fn: func(request *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: &readErrorBody{err: io.ErrUnexpectedEOF}, Request: request}, nil
	}}
	rt := NewRoundTripper(transport, breaker, time.Minute)
	response, err := rt.RoundTrip(requestWithContext(t, context.Background()))
	if err != nil {
		t.Fatal(err)
	}
	_, err = response.Body.Read(make([]byte, 1))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated body error %v", err)
	}
	if state := breaker.State(); state != StateOpen {
		t.Fatalf("truncated body state %s, want open", state)
	}
}

func TestBreakerForbiddenBodyFailureNeverTrips(t *testing.T) {
	clock := &manualClock{now: time.Now()}
	breaker, _, _ := newObservedBreaker(t, 1, time.Minute, clock)
	transport := &scriptedTransport{fn: func(request *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusForbidden, Header: http.Header{}, Body: &readErrorBody{err: io.ErrUnexpectedEOF}, Request: request}, nil
	}}
	rt := NewRoundTripper(transport, breaker, time.Minute)
	response, err := rt.RoundTrip(requestWithContext(t, context.Background()))
	if err != nil {
		t.Fatal(err)
	}
	_, err = response.Body.Read(make([]byte, 1))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("forbidden body error %v", err)
	}
	if state := breaker.State(); state != StateClosed {
		t.Fatalf("forbidden body failure state %s, want closed", state)
	}
}

func TestBreakerBodyEOFReleasesTimeoutContext(t *testing.T) {
	clock := &manualClock{now: time.Now()}
	breaker, _, _ := newObservedBreaker(t, 1, time.Minute, clock)
	var captured context.Context
	transport := &scriptedTransport{fn: func(request *http.Request) (*http.Response, error) {
		captured = request.Context()
		return response(request, http.StatusOK), nil
	}}
	rt := NewRoundTripper(transport, breaker, time.Hour)
	probe, err := rt.RoundTrip(requestWithContext(t, context.Background()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = probe.Body.Close() }()
	if captured.Err() != nil {
		t.Fatalf("body timeout context ended before EOF: %v", captured.Err())
	}
	if _, err := io.ReadAll(probe.Body); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(captured.Err(), context.Canceled) {
		t.Fatalf("body timeout context after EOF: %v", captured.Err())
	}
}

func TestBreakerCloseWithoutEOFCompletesProbeAndReleasesTimeoutContext(t *testing.T) {
	clock := &manualClock{now: time.Now()}
	breaker, _, _ := newObservedBreaker(t, 1, 30*time.Second, clock)
	transport := &scriptedTransport{fn: func(request *http.Request) (*http.Response, error) {
		return nil, &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}
	}}
	rt := NewRoundTripper(transport, breaker, time.Hour)
	_, _ = rt.RoundTrip(requestWithContext(t, context.Background()))
	if state := breaker.State(); state != StateOpen {
		t.Fatalf("breaker state %s, want open", state)
	}
	clock.Advance(31 * time.Second)
	var captured context.Context
	transport.set(func(request *http.Request) (*http.Response, error) {
		captured = request.Context()
		return response(request, http.StatusOK), nil
	})
	probe, err := rt.RoundTrip(requestWithContext(t, context.Background()))
	if err != nil {
		t.Fatal(err)
	}
	if captured.Err() != nil {
		t.Fatalf("body timeout context ended before close: %v", captured.Err())
	}
	if err := probe.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(captured.Err(), context.Canceled) {
		t.Fatalf("body timeout context after close: %v", captured.Err())
	}
	if state := breaker.State(); state != StateClosed {
		t.Fatalf("breaker state %s after close, want closed", state)
	}
}

func TestBreakerForbiddenNeverTripsAndPermdenyStillClassifies(t *testing.T) {
	clock := &manualClock{now: time.Now()}
	breaker, _, _ := newObservedBreaker(t, 3, time.Minute, clock)
	transport := &scriptedTransport{fn: func(request *http.Request) (*http.Response, error) {
		return response(request, http.StatusForbidden), nil
	}}
	rt := NewRoundTripper(transport, breaker, 50*time.Millisecond)
	for range 5 {
		probe, err := rt.RoundTrip(requestWithContext(t, context.Background()))
		if err != nil {
			t.Fatal(err)
		}
		_ = probe.Body.Close()
	}
	if state := breaker.State(); state != StateClosed {
		t.Fatalf("forbidden responses changed breaker state to %s", state)
	}
	forbidden := apierrors.NewForbidden(schema.GroupResource{Resource: "validationruns"}, "run", errors.New("denied"))
	decision := permdeny.Classify(forbidden, permdeny.Operation{Verb: "update", Resource: "validationruns", Namespace: "kimera-system", Name: "run"})
	if !decision.Blocked || decision.Reason != permdeny.Reason {
		t.Fatalf("permdeny decision %+v, want blocked RBACDenied", decision)
	}
}

func TestBreakerCallerCancellationNeverTripsButChildDeadlineDoes(t *testing.T) {
	clock := &manualClock{now: time.Now()}
	breaker, _, _ := newObservedBreaker(t, 2, time.Minute, clock)
	transport := &scriptedTransport{fn: func(request *http.Request) (*http.Response, error) {
		return nil, request.Context().Err()
	}}
	rt := NewRoundTripper(transport, breaker, time.Hour)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for range 4 {
		_, err := rt.RoundTrip(requestWithContext(t, cancelled))
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("caller cancellation error %v", err)
		}
	}
	if state := breaker.State(); state != StateClosed {
		t.Fatalf("caller cancellation changed breaker state to %s", state)
	}

	timeoutClock := &manualClock{now: time.Now()}
	timeoutBreaker, _, _ := newObservedBreaker(t, 1, time.Minute, timeoutClock)
	slow := &scriptedTransport{fn: func(request *http.Request) (*http.Response, error) {
		time.Sleep(20 * time.Millisecond)
		return nil, context.DeadlineExceeded
	}}
	timeoutRT := NewRoundTripper(slow, timeoutBreaker, 5*time.Millisecond)
	_, err := timeoutRT.RoundTrip(requestWithContext(t, context.Background()))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("child deadline error %v", err)
	}
	if state := timeoutBreaker.State(); state != StateOpen {
		t.Fatalf("child deadline state %s, want open", state)
	}
}

func TestRoundTripperWatchOutlivesCallTimeout(t *testing.T) {
	clock := &manualClock{now: time.Unix(0, 0)}
	breaker := NewBreaker("watch", Settings{FailureThreshold: 1, OpenDuration: time.Minute, HalfOpenProbes: 1}, clock.Now)
	transport := &scriptedTransport{fn: func(request *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("")), Request: request}, nil
	}}
	rt := NewRoundTripper(transport, breaker, 50*time.Millisecond)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/pods?watch=true", nil)
	response, err := rt.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)
	if cause := context.Cause(response.Request.Context()); cause != nil {
		t.Fatalf("watch context ended after call timeout: %v", cause)
	}
	_ = response.Body.Close()
}
