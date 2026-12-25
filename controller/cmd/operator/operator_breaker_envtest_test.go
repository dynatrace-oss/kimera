//go:build envtest

package main

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/dynatrace-oss/kimera/controller/internal/apibreaker"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
)

func TestEnvtestInstrumentedTransportReadsResponseBodies(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			ctx := context.Background()
			raw, err := kubernetes.NewForConfig(env.Config)
			if err != nil {
				t.Fatal(err)
			}
			namespace := "breaker-body-" + strings.ReplaceAll(version, ".", "-")
			if _, err := raw.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
			payload := strings.Repeat("x", 64*1024)
			for index := range 8 {
				configMap := &corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("body-fixture-%d", index), Namespace: namespace},
					Data:       map[string]string{"payload": payload},
				}
				if _, err := raw.CoreV1().ConfigMaps(namespace).Create(ctx, configMap, metav1.CreateOptions{}); err != nil {
					t.Fatal(err)
				}
			}

			instrumentedConfig := rest.CopyConfig(env.Config)
			breakers := apibreaker.NewRegistry(apibreaker.Settings{FailureThreshold: 1, OpenDuration: time.Minute, HalfOpenProbes: 1}, time.Now)
			instrumentRESTConfig(instrumentedConfig, operatorconfig.Config{BreakerCallTimeout: 5 * time.Second}, breakers)
			instrumented, err := kubernetes.NewForConfig(instrumentedConfig)
			if err != nil {
				t.Fatal(err)
			}
			list, err := instrumented.CoreV1().ConfigMaps(namespace).List(ctx, metav1.ListOptions{})
			if err != nil {
				t.Fatalf("instrumented multi-chunk list failed: %v", err)
			}
			if len(list.Items) != 8 {
				t.Fatalf("instrumented list returned %d configmaps, want 8", len(list.Items))
			}

			watchTimeout := int64(1)
			watcher, err := instrumented.CoreV1().ConfigMaps(namespace).Watch(ctx, metav1.ListOptions{ResourceVersion: list.ResourceVersion, TimeoutSeconds: &watchTimeout})
			if err != nil {
				t.Fatalf("instrumented watch failed before streaming: %v", err)
			}
			defer watcher.Stop()
			for index := range 2 {
				configMap := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("watch-marker-%d", index), Namespace: namespace}}
				if _, err := raw.CoreV1().ConfigMaps(namespace).Create(ctx, configMap, metav1.CreateOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			added := 0
			closed := false
			deadline := time.After(4 * time.Second)
			for !closed {
				select {
				case event, ok := <-watcher.ResultChan():
					if !ok {
						closed = true
						continue
					}
					if event.Type == watch.Error {
						t.Fatalf("instrumented watch stream returned error event: %+v", event.Object)
					}
					if event.Type == watch.Added {
						added++
					}
				case <-deadline:
					t.Fatal("instrumented watch stream did not finish within the server timeout")
				}
			}
			if added != 2 {
				t.Fatalf("instrumented watch received %d added events, want 2", added)
			}
			if state := breakers.Breaker(kubernetesAPIBreakerID).State(); state != apibreaker.StateClosed {
				t.Fatalf("successful body consumption changed breaker state to %s", state)
			}
		})
	}
}
