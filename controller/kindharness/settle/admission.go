package settle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"

	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

const monitorAgent = "kimera-settle-monitor/" + harnesskit.Version

var admissionResources = []string{"validatingadmissionpolicies", "validatingadmissionpolicybindings"}

func monitorClient(config *rest.Config, userAgent string) (dynamic.Interface, error) {
	config = rest.CopyConfig(config)
	config.UserAgent = userAgent
	client, err := dynamic.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("build %s client: %w", userAgent, err)
	}
	return client, nil
}

func admissionResource(client dynamic.Interface, resource string) dynamic.ResourceInterface {
	return client.Resource(schema.GroupVersionResource{Group: "admissionregistration.k8s.io", Version: "v1", Resource: resource})
}

func useNumberCompact(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var canonical any
	if err := decoder.Decode(&canonical); err != nil {
		return nil, err
	}
	return json.Marshal(canonical)
}

// LiveDigest hashes the sorted {kind, name, uid, resourceVersion, spec} projections.
func LiveDigest(objects []unstructured.Unstructured) (string, error) {
	encoded := []string{}
	for _, object := range objects {
		spec, ok := object.Object["spec"].(map[string]any)
		if !ok {
			return "", fmt.Errorf("%s has no spec object", object.GetName())
		}
		data, err := useNumberCompact(map[string]any{
			"kind": object.GetKind(), "spec": spec,
			"metadata": map[string]any{"name": object.GetName(), "uid": object.GetUID(), "resourceVersion": object.GetResourceVersion()},
		})
		if err != nil {
			return "", fmt.Errorf("encode %s: %w", object.GetName(), err)
		}
		encoded = append(encoded, string(data))
	}
	slices.Sort(encoded)
	raw := make([]json.RawMessage, len(encoded))
	for i, e := range encoded {
		raw[i] = json.RawMessage(e)
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return "", fmt.Errorf("encode live inventory: %w", err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func snapshot(ctx context.Context, client dynamic.Interface) (string, []string, []unstructured.Unstructured, error) {
	objects, versions := []unstructured.Unstructured{}, []string{}
	for _, resource := range admissionResources {
		list, err := admissionResource(client, resource).List(ctx, metav1.ListOptions{})
		if err != nil {
			return "", nil, nil, fmt.Errorf("list %s: %w", resource, err)
		}
		objects = append(objects, list.Items...)
		versions = append(versions, list.GetResourceVersion())
	}
	digest, err := LiveDigest(objects)
	return digest, versions, objects, err
}

// SettleAdmissionStatus waits out the one-time policy status write and returns the live digest.
func SettleAdmissionStatus(ctx context.Context, config *rest.Config, recordPath string) (string, error) {
	client, err := monitorClient(config, monitorAgent)
	if err != nil {
		return "", err
	}
	digest := ""
	var settled []unstructured.Unstructured
	err = harnesskit.Poll(ctx, 30*time.Second, 2*time.Second, func(ctx context.Context) (bool, error) {
		var objects []unstructured.Unstructured
		digest, _, objects, err = snapshot(ctx, client)
		if err != nil {
			return false, err
		}
		for _, object := range objects {
			if object.GetKind() != "ValidatingAdmissionPolicy" {
				continue
			}
			observed, _, _ := unstructured.NestedInt64(object.Object, "status", "observedGeneration")
			_, checked, _ := unstructured.NestedMap(object.Object, "status", "typeChecking")
			if observed < object.GetGeneration() || !checked {
				return false, fmt.Errorf("%s status not settled", object.GetName())
			}
		}
		settled = objects
		return true, nil
	})
	if err != nil {
		return "", err
	}
	return digest, writeJSONFile(recordPath, settled)
}

// AdmissionMonitor watches both admissionregistration resources through one trial window.
type AdmissionMonitor struct {
	client   dynamic.Interface
	watchers []watch.Interface
	digest   string

	mu       sync.Mutex
	stopping bool
	fatal    *Fatal
	group    sync.WaitGroup
}

// StartAdmissionMonitor snapshots the inventory, requires it to match baseline and watches it.
func StartAdmissionMonitor(ctx context.Context, config *rest.Config, baseline string) (*AdmissionMonitor, error) {
	client, err := monitorClient(config, monitorAgent)
	if err != nil {
		return nil, err
	}
	digest, versions, _, err := snapshot(ctx, client)
	if err != nil {
		return nil, err
	}
	if digest != baseline {
		return nil, &Fatal{"admission-inventory-drift", fmt.Errorf("pre-trial digest %s, baseline %s", digest, baseline)}
	}
	m := &AdmissionMonitor{client: client, digest: digest}
	for i, resource := range admissionResources {
		watcher, err := admissionResource(client, resource).Watch(ctx, metav1.ListOptions{ResourceVersion: versions[i]})
		if err != nil {
			return nil, &Fatal{"admission-watch-error", err}
		}
		m.watchers = append(m.watchers, watcher)
		m.group.Add(1)
		go m.consume(watcher)
	}
	return m, nil
}

func (m *AdmissionMonitor) consume(watcher watch.Interface) {
	defer m.group.Done()
	for event := range watcher.ResultChan() {
		class := "admission-inventory-drift"
		if event.Type != watch.Added && event.Type != watch.Modified && event.Type != watch.Deleted {
			class = "admission-watch-error"
		}
		m.flag(class, fmt.Errorf("watch event %s", event.Type))
	}
	m.flag("admission-watch-error", errors.New("watch closed unexpectedly"))
}

func (m *AdmissionMonitor) flag(class string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.stopping && m.fatal == nil {
		m.fatal = &Fatal{class, err}
	}
}

// Stop ends the watches and requires the post-trial snapshot to equal the pre-trial one.
func (m *AdmissionMonitor) Stop(ctx context.Context) error {
	m.mu.Lock()
	m.stopping = true
	m.mu.Unlock()
	for _, watcher := range m.watchers {
		watcher.Stop()
	}
	m.group.Wait()
	if m.fatal != nil {
		return m.fatal
	}
	digest, _, _, err := snapshot(ctx, m.client)
	if err != nil {
		return err
	}
	if digest != m.digest {
		return &Fatal{"admission-inventory-drift", fmt.Errorf("post-trial digest %s, pre-trial %s", digest, m.digest)}
	}
	return nil
}
