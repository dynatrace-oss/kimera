package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/dynatrace-oss/kimera/controller/approval"
	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit/approvalfixture"
)

const (
	operatorNamespace = "kimera-system"
	managedNamespace  = "unguard"
	controllerUser    = "system:serviceaccount:kimera-system:kimera-controller"
	trustAudience     = "kimera-operator"
	trustIssuer       = "kimera-kindharness"
	// diagnosticEnv keeps a cluster whose blocked gates are recorded so the remaining rows can
	// be observed; make and CI never set it and the exact-install-surface check fails while any gate is recorded.
	diagnosticEnv = "KIMERA_KIND_DIAGNOSTIC"
)

type installRun struct {
	*createRun
	admin   *harnesskit.Clients
	blocked []string
}

// gate fails create on a blocked requirement unless the diagnostic mode records it.
func (i *installRun) gate(name string, err error) error {
	if os.Getenv(diagnosticEnv) != "1" {
		return fmt.Errorf("blocked gate %s: %w", name, err)
	}
	i.logger.Warn("blocked gate recorded", "gate", name, "error", err)
	i.blocked = append(i.blocked, name+": "+err.Error())
	return nil
}

func (c *createRun) config(parts ...string) string {
	return filepath.Join(append([]string{c.installConfigDir()}, parts...)...)
}

func (c *createRun) install(ctx context.Context) error {
	admin, err := c.rt.AdminClients()
	if err != nil {
		return err
	}
	run := &installRun{createRun: c, admin: admin}
	for _, step := range []struct {
		name string
		run  func(context.Context) error
	}{
		{"namespaces", run.namespaces},
		{"crds", run.crds},
		{"discovery", run.discovery},
		{"rbac", run.rbac},
		{"admission", run.admission},
		{"trust-bundle", run.trustBundle},
		{"operator", run.operator},
		{"inventory", run.inventory},
	} {
		if err := step.run(ctx); err != nil {
			return fmt.Errorf("install %s: %w", step.name, err)
		}
		c.logger.Info("installed", "step", step.name)
	}
	return c.mark(harnesskit.PhaseInstalled)
}

func (i *installRun) namespaces(ctx context.Context) error {
	uids := map[string]string{}
	for _, name := range []string{operatorNamespace, managedNamespace, metav1.NamespaceSystem} {
		if err := harnesskit.EnsureNamespace(ctx, i.admin, name); err != nil {
			return err
		}
		ns, err := i.admin.Kube.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return fmt.Errorf("read namespace %s: %w", name, err)
		}
		uids[name] = string(ns.UID)
	}
	return i.rt.UpdateState(func(s *harnesskit.State) error { s.UIDs = uids; return nil })
}

func (i *installRun) apply(ctx context.Context, objects []*unstructured.Unstructured) error {
	for _, object := range objects {
		if err := i.admin.Client.Create(ctx, object.DeepCopy()); err != nil {
			return fmt.Errorf("create %s %s: %w", object.GetKind(), object.GetName(), err)
		}
	}
	return nil
}

func (i *installRun) crds(ctx context.Context) error {
	objects, err := harnesskit.ReadManifests(i.config("crd", "bases"))
	if err != nil {
		return err
	}
	if err := i.apply(ctx, objects); err != nil {
		return err
	}
	for _, object := range objects {
		if err := harnesskit.Poll(ctx, time.Minute, time.Second, func(ctx context.Context) (bool, error) {
			crd := &apiextensionsv1.CustomResourceDefinition{}
			if err := i.admin.Client.Get(ctx, client.ObjectKey{Name: object.GetName()}, crd); err != nil {
				return false, err
			}
			for _, condition := range crd.Status.Conditions {
				if condition.Type == apiextensionsv1.Established && condition.Status == apiextensionsv1.ConditionTrue {
					return true, nil
				}
			}
			return false, fmt.Errorf("CRD %s not Established", crd.Name)
		}); err != nil {
			return err
		}
	}
	return nil
}

func (i *installRun) discovery(context.Context) error {
	groups, err := i.admin.Kube.Discovery().ServerGroups()
	if err != nil {
		return fmt.Errorf("discover API groups: %w", err)
	}
	surface := auditcompare.Discovery{Groups: []auditcompare.DiscoveryGroup{}}
	for _, group := range groups.Groups {
		entry := auditcompare.DiscoveryGroup{Name: group.Name, Versions: []string{}}
		for _, version := range group.Versions {
			entry.Versions = append(entry.Versions, version.Version)
		}
		surface.Groups = append(surface.Groups, entry)
	}
	encoded, err := json.Marshal(surface)
	if err != nil {
		return fmt.Errorf("encode discovery: %w", err)
	}
	return i.rt.UpdateState(func(s *harnesskit.State) error { s.Discovery = encoded; return nil })
}

func (i *installRun) rbacObjects() ([]*unstructured.Unstructured, error) {
	return harnesskit.ReadManifests(i.config("rbac"), "permission-matrix.yaml")
}

type propagation struct {
	Binding string `json:"binding"`
	authorizationv1.SubjectAccessReviewSpec
}

// propagationProbes builds one SubjectAccessReview per installed binding.
func propagationProbes(objects []*unstructured.Unstructured) ([]propagation, error) {
	roles := map[string]*unstructured.Unstructured{}
	for _, object := range objects {
		if object.GetKind() == "ClusterRole" || object.GetKind() == "Role" {
			roles[object.GetKind()+"/"+object.GetName()] = object
		}
	}
	probes := []propagation{}
	for _, object := range objects {
		kind := object.GetKind()
		if kind != "RoleBinding" && kind != "ClusterRoleBinding" {
			continue
		}
		roleKind, _, _ := unstructured.NestedString(object.Object, "roleRef", "kind")
		roleName, _, _ := unstructured.NestedString(object.Object, "roleRef", "name")
		subjects, _, _ := unstructured.NestedSlice(object.Object, "subjects")
		role := roles[roleKind+"/"+roleName]
		if role == nil || len(subjects) != 1 {
			return nil, fmt.Errorf("binding %s: role or subject missing", object.GetName())
		}
		subject, _ := subjects[0].(map[string]any)
		rules, _, _ := unstructured.NestedSlice(role.Object, "rules")
		if len(rules) == 0 {
			return nil, fmt.Errorf("role %s has no rules", roleName)
		}
		rule, _ := rules[0].(map[string]any)
		group, resource, verb := first(rule, "apiGroups"), first(rule, "resources"), first(rule, "verbs")
		resource, subresource, _ := strings.Cut(resource, "/")
		namespace := object.GetNamespace()
		if kind == "ClusterRoleBinding" && (resource == "pods" || resource == "deployments") {
			namespace = managedNamespace
		}
		probes = append(probes, propagation{Binding: object.GetName(), SubjectAccessReviewSpec: authorizationv1.SubjectAccessReviewSpec{
			User:               fmt.Sprintf("system:serviceaccount:%v:%v", subject["namespace"], subject["name"]),
			ResourceAttributes: &authorizationv1.ResourceAttributes{Group: group, Resource: resource, Subresource: subresource, Verb: verb, Namespace: namespace},
		}})
	}
	return probes, nil
}

func first(rule map[string]any, key string) string {
	values, _ := rule[key].([]any)
	if len(values) == 0 {
		return ""
	}
	value, _ := values[0].(string)
	return value
}

func (i *installRun) review(ctx context.Context, spec authorizationv1.SubjectAccessReviewSpec) (authorizationv1.SubjectAccessReviewStatus, error) {
	review, err := i.admin.Kube.AuthorizationV1().SubjectAccessReviews().Create(ctx, &authorizationv1.SubjectAccessReview{Spec: spec}, metav1.CreateOptions{})
	if err != nil {
		return authorizationv1.SubjectAccessReviewStatus{}, fmt.Errorf("subject access review: %w", err)
	}
	return review.Status, nil
}

func (i *installRun) rbac(ctx context.Context) error {
	objects, err := i.rbacObjects()
	if err != nil {
		return err
	}
	if err := i.apply(ctx, objects); err != nil {
		return err
	}
	probes, err := propagationProbes(objects)
	if err != nil {
		return err
	}
	results := []map[string]any{}
	err = harnesskit.Poll(ctx, time.Minute, 2*time.Second, func(ctx context.Context) (bool, error) {
		results = results[:0]
		var errs []error
		for _, probe := range probes {
			status, err := i.review(ctx, probe.SubjectAccessReviewSpec)
			results = append(results, map[string]any{"probe": probe, "status": status})
			if err != nil || !status.Allowed || status.Denied || status.EvaluationError != "" {
				errs = append(errs, fmt.Errorf("binding %s not visible: %+v %v", probe.Binding, status, err))
			}
		}
		return len(errs) == 0, errors.Join(errs...)
	})
	return errors.Join(err, writeJSON(i.rt.Artifact("rbac-initial-propagation.json"), results))
}

func (i *installRun) trustBundle(ctx context.Context) error {
	key, err := approvalfixture.GenerateKey()
	if err != nil {
		return err
	}
	bundle, err := approvalfixture.BuildBundle(trustAudience, []approvalfixture.BundleKey{{Key: key, Issuer: trustIssuer}}, nil)
	if err != nil {
		return err
	}
	if _, err := approval.NewVerifier(bundle, noNonce{}, time.Now); err != nil {
		return fmt.Errorf("round-trip trust bundle: %w", err)
	}
	if err := harnesskit.WriteFileAtomic(filepath.Join(i.rt.Dir, "signing-key"), key); err != nil {
		return err
	}
	_, err = i.admin.Kube.CoreV1().ConfigMaps(operatorNamespace).Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "kimera-trust-bundle", Namespace: operatorNamespace},
		Data:       map[string]string{"bundle.json": string(bundle)},
	}, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("create trust bundle: %w", err)
	}
	return nil
}

type noNonce struct{}

func (noNonce) LookupNonce(context.Context, string) (approval.NonceState, error) {
	return approval.NonceAbsent, nil
}

func absent(ctx context.Context, c client.Client, key client.ObjectKey, object client.Object) error {
	return harnesskit.Poll(ctx, time.Minute, time.Second, func(ctx context.Context) (bool, error) {
		err := c.Get(ctx, key, object)
		if apierrors.IsNotFound(err) {
			return true, nil
		}
		return false, fmt.Errorf("%s still present: %v", key, err)
	})
}

func captureOperatorLogs(ctx context.Context, rt harnesskit.Runtime) error {
	admin, err := rt.AdminClients()
	if err != nil {
		return err
	}
	pods, err := admin.Kube.CoreV1().Pods(operatorNamespace).List(ctx, metav1.ListOptions{})
	if err != nil || len(pods.Items) == 0 {
		return fmt.Errorf("list operator pods: %d %w", len(pods.Items), err)
	}
	logs, err := harnesskit.PodLogs(ctx, admin, operatorNamespace, pods.Items[0].Name)
	if err != nil {
		return err
	}
	return harnesskit.WriteFileAtomic(rt.Artifact("operator-logs.txt"), []byte(logs))
}
