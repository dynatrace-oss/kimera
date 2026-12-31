package harnesskit

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
)

// ClockProbe is one apiserver Date observation and its round trip.
type ClockProbe struct {
	ServerDate   time.Time     `json:"serverDate"`
	RoundTrip    time.Duration `json:"roundTripNanos"`
	HostSent     time.Time     `json:"hostSent"`
	HostReceived time.Time     `json:"hostReceived"`
}

// Interval is the conservative server-time interval of the observation.
func (p ClockProbe) Interval() (lower, upper time.Time) {
	margin := time.Duration(math.Ceil(p.RoundTrip.Seconds()))*time.Second + time.Second
	return p.ServerDate.Add(-margin), p.ServerDate.Add(margin)
}

// ProbeClock reads the apiserver Date header from /readyz.
func ProbeClock(ctx context.Context, config *rest.Config) (ClockProbe, error) {
	transport, err := rest.TransportFor(config)
	if err != nil {
		return ClockProbe{}, fmt.Errorf("build probe transport: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, config.Host+"/readyz", nil)
	if err != nil {
		return ClockProbe{}, fmt.Errorf("build readyz probe: %w", err)
	}
	request.Header.Set("User-Agent", AdminUserAgent)
	sent := time.Now()
	response, err := transport.RoundTrip(request)
	if err != nil {
		return ClockProbe{}, fmt.Errorf("probe readyz: %w", err)
	}
	received := time.Now()
	defer func() { _ = response.Body.Close() }() // body unused
	if response.StatusCode != http.StatusOK {
		return ClockProbe{}, fmt.Errorf("probe readyz: %s", response.Status)
	}
	date, err := http.ParseTime(response.Header.Get("Date"))
	if err != nil {
		return ClockProbe{}, fmt.Errorf("parse readyz Date: %w", err)
	}
	return ClockProbe{ServerDate: date, RoundTrip: received.Sub(sent), HostSent: sent.UTC(), HostReceived: received.UTC()}, nil
}

// ScrapeMetrics returns the apiserver /metrics text.
func ScrapeMetrics(ctx context.Context, clients *Clients) ([]byte, error) {
	body, err := clients.Kube.Discovery().RESTClient().Get().AbsPath("/metrics").DoRaw(ctx)
	if err != nil {
		return nil, fmt.Errorf("scrape apiserver metrics: %w", err)
	}
	return body, nil
}

// APIServerPod returns the single kube-apiserver static pod.
func APIServerPod(ctx context.Context, clients *Clients) (*corev1.Pod, error) {
	pods, err := clients.Kube.CoreV1().Pods(metav1.NamespaceSystem).List(ctx, metav1.ListOptions{LabelSelector: "component=kube-apiserver"})
	if err != nil {
		return nil, fmt.Errorf("list apiserver pods: %w", err)
	}
	if len(pods.Items) != 1 {
		return nil, fmt.Errorf("want one apiserver pod, got %d", len(pods.Items))
	}
	return &pods.Items[0], nil
}

// Identity is the apiserver continuity triple.
type Identity struct {
	UID          string `json:"uid"`
	ContainerID  string `json:"containerID"`
	RestartCount int32  `json:"restartCount"`
}

// APIServerIdentity reads the continuity triple; an empty containerID fails.
func APIServerIdentity(ctx context.Context, clients *Clients) (Identity, error) {
	pod, err := APIServerPod(ctx, clients)
	if err != nil {
		return Identity{}, err
	}
	if len(pod.Status.ContainerStatuses) != 1 || pod.Status.ContainerStatuses[0].ContainerID == "" {
		return Identity{}, fmt.Errorf("apiserver container status missing")
	}
	status := pod.Status.ContainerStatuses[0]
	return Identity{UID: string(pod.UID), ContainerID: status.ContainerID, RestartCount: status.RestartCount}, nil
}
