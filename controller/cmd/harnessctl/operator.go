package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/kindharness/credclosure"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

const operatorImageEnv = "KIMERA_OPERATOR_IMAGE"

func selectOperatorImage(installed, override string) (string, credclosure.ImageMode) {
	if override != "" {
		return override, credclosure.ExternalUnproven
	}
	return installed, credclosure.HarnessBuild
}

func toUnstructured(object runtime.Object) (map[string]any, error) {
	out, err := runtime.DefaultUnstructuredConverter.ToUnstructured(object)
	if err != nil {
		return nil, fmt.Errorf("convert %T: %w", object, err)
	}
	return out, nil
}

func (i *installRun) operator(ctx context.Context) error {
	state, err := i.rt.LoadState()
	if err != nil {
		return err
	}
	image, mode := selectOperatorImage(state.Images["operator"].DigestRef, os.Getenv(operatorImageEnv))
	build := credclosure.Build{Mode: mode}
	if mode == credclosure.HarnessBuild {
		if build.Dockerfile, err = os.ReadFile(i.root + "/controller/kindharness/image/Dockerfile.operator"); err != nil {
			return fmt.Errorf("read operator Dockerfile: %w", err)
		}
	}
	ca, err := i.admin.Kube.CoreV1().ConfigMaps(operatorNamespace).Get(ctx, "kube-root-ca.crt", metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("read cluster CA: %w", err)
	}
	if err := credclosure.CheckCA([]byte(ca.Data["ca.crt"])); err != nil {
		return err
	}
	params := credclosure.Params{Image: image, KubeSystemUID: state.UIDs[metav1.NamespaceSystem], UnguardUID: state.UIDs[managedNamespace]}
	manifest := credclosure.Manifest(params)
	desired, err := toUnstructured(manifest)
	if err != nil {
		return err
	}
	if _, err := i.admin.Kube.AppsV1().Deployments(operatorNamespace).Create(ctx, manifest, metav1.CreateOptions{}); err != nil {
		return fmt.Errorf("create operator deployment: %w", err)
	}
	if err := i.rt.UpdateState(func(s *harnesskit.State) error { s.OperatorImage = image; return nil }); err != nil {
		return err
	}
	pod, err := i.operatorReady(ctx)
	if err == nil {
		err = i.workersStarted(ctx)
	}
	if pod != nil {
		if recordErr := i.rt.RecordPod(pod, harnesskit.RoleOperator); recordErr != nil {
			return errors.Join(err, recordErr)
		}
	}
	if err != nil {
		return errors.Join(err, i.diagnoseOperator(ctx))
	}
	if err := i.verifyProjection(ctx, desired, pod, params, build); err != nil {
		return err
	}
	return i.verifyProcessEnv(ctx, manifest.Spec.Template.Spec.Containers[0].Env, pod)
}

// operatorReady requires a Ready, never-restarted pod.
func (i *installRun) operatorReady(ctx context.Context) (*corev1.Pod, error) {
	var pod *corev1.Pod
	err := harnesskit.Poll(ctx, 2*time.Minute, time.Second, func(ctx context.Context) (bool, error) {
		pods, err := i.admin.Kube.CoreV1().Pods(operatorNamespace).List(ctx, metav1.ListOptions{LabelSelector: "app.kubernetes.io/name=" + credclosure.Name})
		if err != nil || len(pods.Items) != 1 {
			return false, fmt.Errorf("operator pods %d: %v", len(pods.Items), err)
		}
		pod = &pods.Items[0]
		if !harnesskit.Ready(pod) || len(pod.Status.ContainerStatuses) != 1 {
			return false, fmt.Errorf("operator not ready: %+v", pod.Status)
		}
		if pod.Status.ContainerStatuses[0].RestartCount != 0 {
			return true, errors.New("operator restarted during startup")
		}
		return true, nil
	})
	return pod, err
}

// workersStarted proves a started worker: the control reconciler records observedGeneration on
// a canary EmergencyControl. The operator sets no controller-runtime logger to show it.
func (i *installRun) workersStarted(ctx context.Context) error {
	canary := &validationv1alpha1.EmergencyControl{ObjectMeta: metav1.ObjectMeta{Name: "global"}}
	if err := i.admin.Client.Create(ctx, canary); err != nil {
		return fmt.Errorf("create worker canary: %w", err)
	}
	err := harnesskit.Poll(ctx, 2*time.Minute, time.Second, func(ctx context.Context) (bool, error) {
		current := &validationv1alpha1.EmergencyControl{}
		if err := i.admin.Client.Get(ctx, client.ObjectKeyFromObject(canary), current); err != nil {
			return false, err
		}
		if current.Status.ObservedGeneration != current.Generation {
			return false, errors.New("no worker observed the canary EmergencyControl")
		}
		return true, nil
	})
	return errors.Join(err, i.admin.Client.Delete(ctx, canary), absent(ctx, i.admin.Client, client.ObjectKeyFromObject(canary), &validationv1alpha1.EmergencyControl{}))
}

func (i *installRun) diagnoseOperator(ctx context.Context) error {
	events, err := i.admin.Kube.CoreV1().Events(operatorNamespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list operator events: %w", err)
	}
	return errors.Join(writeJSON(i.rt.Artifact("operator-events.json"), events.Items), captureOperatorLogs(ctx, i.rt))
}

func (i *installRun) verifyProjection(ctx context.Context, desired map[string]any, pod *corev1.Pod, params credclosure.Params, build credclosure.Build) error {
	live, err := i.admin.Kube.AppsV1().Deployments(operatorNamespace).Get(ctx, credclosure.Name, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("read live deployment: %w", err)
	}
	account, err := i.admin.Kube.CoreV1().ServiceAccounts(operatorNamespace).Get(ctx, credclosure.ServiceAccountName, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("read live serviceaccount: %w", err)
	}
	// Typed reads drop TypeMeta; the projection models the wire object.
	live.APIVersion, live.Kind = "apps/v1", "Deployment"
	pod.APIVersion, pod.Kind = "v1", "Pod"
	account.APIVersion, account.Kind = "v1", "ServiceAccount"
	objects := []map[string]any{}
	for _, object := range []runtime.Object{live, pod, account} {
		converted, err := toUnstructured(object)
		if err != nil {
			return err
		}
		objects = append(objects, converted)
	}
	projection, err := credclosure.VerifyLive(desired, objects[0], objects[1], objects[2], params, build)
	if err != nil {
		if dumpErr := writeJSON(i.rt.Artifact("operator-live-objects.json"), objects); dumpErr != nil {
			return errors.Join(err, dumpErr)
		}
		return err
	}
	return i.rt.UpdateState(func(s *harnesskit.State) error { s.OperatorDeploymentCredentialProjection = projection; return nil })
}

// verifyProcessEnv reads the operator's initial environment once; only key names are kept.
func (i *installRun) verifyProcessEnv(ctx context.Context, rendered []corev1.EnvVar, pod *corev1.Pod) error {
	_, id, ok := strings.Cut(pod.Status.ContainerStatuses[0].ContainerID, "://")
	if !ok {
		return fmt.Errorf("operator container id missing")
	}
	out, err := i.tools.Run(ctx, nil, i.tools.Docker, "exec", pod.Spec.NodeName, "crictl", "inspect", id)
	if err != nil {
		return errors.New("crictl inspect of the operator container failed")
	}
	var inspect struct {
		Info struct {
			PID int `json:"pid"`
		} `json:"info"`
	}
	if err := json.Unmarshal(out, &inspect); err != nil || inspect.Info.PID <= 0 {
		return errors.New("operator host pid missing from inspect")
	}
	environ, err := i.tools.Run(ctx, nil, i.tools.Docker, "exec", pod.Spec.NodeName, "cat", "/proc/"+strconv.Itoa(inspect.Info.PID)+"/environ")
	if err != nil {
		return errors.New("read operator process environment failed")
	}
	service, err := i.admin.Kube.CoreV1().Services(metav1.NamespaceDefault).Get(ctx, "kubernetes", metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("read master service: %w", err)
	}
	system, err := credclosure.SystemEnvironment(service)
	if err != nil {
		return err
	}
	verdict, verifyErr := credclosure.VerifyProcessEnv(environ, rendered, system["KUBERNETES_SERVICE_HOST"], system["KUBERNETES_SERVICE_PORT"])
	current, err := i.admin.Kube.CoreV1().Pods(operatorNamespace).Get(ctx, pod.Name, metav1.GetOptions{})
	if err != nil || current.UID != pod.UID || current.Status.ContainerStatuses[0].ContainerID != pod.Status.ContainerStatuses[0].ContainerID || current.Status.ContainerStatuses[0].RestartCount != 0 {
		return errors.Join(errors.New("operator container changed during environment capture"), err)
	}
	return errors.Join(writeJSON(i.rt.Artifact("operator-process-env.json"), verdict), verifyErr)
}

type inventoryEntry struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
}

// inventory captures the installed surface once, after readiness.
func (i *installRun) inventory(ctx context.Context) error {
	entries := []inventoryEntry{}
	for _, list := range harnesskit.InventoryLists() {
		if err := i.admin.Client.List(ctx, list.List, client.InNamespace(list.Namespace)); err != nil {
			return fmt.Errorf("list %s: %w", list.Kind, err)
		}
		names, err := harnesskit.ListNames(list.List)
		if err != nil {
			return err
		}
		for _, name := range names {
			if list.Keep == nil || list.Keep(name) {
				entries = append(entries, inventoryEntry{Kind: list.Kind, Namespace: list.Namespace, Name: name})
			}
		}
	}
	slices.SortFunc(entries, func(a, b inventoryEntry) int {
		return strings.Compare(a.Kind+"/"+a.Namespace+"/"+a.Name, b.Kind+"/"+b.Namespace+"/"+b.Name)
	})
	encoded, err := json.Marshal(map[string]any{"objects": entries, "blockedGates": append([]string{}, i.blocked...)})
	if err != nil {
		return fmt.Errorf("encode inventory: %w", err)
	}
	if err := harnesskit.WriteFileAtomic(i.rt.Artifact("install-inventory.json"), encoded); err != nil {
		return err
	}
	return i.rt.UpdateState(func(s *harnesskit.State) error { s.InstallInventory = encoded; return nil })
}

const suiteBudget, suiteMargin = 40 * time.Minute, 42 * time.Minute

// runRefreshToken mints the one-hour scaffolding credential immediately before the suites.
func runRefreshToken(ctx context.Context, a *app, args []string) error {
	rt, _, err := a.selected(flag.NewFlagSet("refresh-controller-token", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	admin, err := rt.AdminClients()
	if err != nil {
		return err
	}
	minted := time.Now()
	token, expires, err := controllerToken(ctx, admin, 3600)
	if err != nil {
		return err
	}
	if expires.Sub(minted) < suiteMargin {
		return fmt.Errorf("controller token expires in %s, under %s", expires.Sub(minted), suiteMargin)
	}
	if err := harnesskit.WriteFileAtomic(rt.Dir+"/controller-token", []byte(token)); err != nil {
		return err
	}
	return rt.UpdateState(func(s *harnesskit.State) error {
		s.ControllerTokenMetadata = &harnesskit.TokenMetadata{ExpiresAt: expires.UTC().Format(time.RFC3339), SuiteDeadline: minted.Add(suiteBudget).UTC().Format(time.RFC3339), SHA256: digest(token)}
		return nil
	})
}
