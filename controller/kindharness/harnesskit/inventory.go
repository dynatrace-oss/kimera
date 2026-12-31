package harnesskit

import (
	"fmt"
	"slices"
	"strings"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// InventoryList is one listed kind of the installed surface.
type InventoryList struct {
	Kind, Namespace string
	List            client.ObjectList
	Keep            func(string) bool
}

// InventoryLists enumerates everything the harness install can create, plus anything else
// in the two Kimera namespaces.
func InventoryLists() []InventoryList {
	kimera := func(name string) bool { return strings.Contains(name, "kimera") }
	lists := []InventoryList{
		{"CustomResourceDefinition", "", &apiextensionsv1.CustomResourceDefinitionList{}, nil},
		{"ValidatingAdmissionPolicy", "", &admissionv1.ValidatingAdmissionPolicyList{}, nil},
		{"ValidatingAdmissionPolicyBinding", "", &admissionv1.ValidatingAdmissionPolicyBindingList{}, nil},
		{"ValidatingWebhookConfiguration", "", &admissionv1.ValidatingWebhookConfigurationList{}, nil},
		{"MutatingWebhookConfiguration", "", &admissionv1.MutatingWebhookConfigurationList{}, nil},
		{"ClusterRole", "", &rbacv1.ClusterRoleList{}, kimera},
		{"ClusterRoleBinding", "", &rbacv1.ClusterRoleBindingList{}, kimera},
	}
	for _, namespace := range []string{"kimera-system", "unguard"} {
		lists = append(lists,
			InventoryList{"ServiceAccount", namespace, &corev1.ServiceAccountList{}, nil},
			InventoryList{"ConfigMap", namespace, &corev1.ConfigMapList{}, nil},
			InventoryList{"Secret", namespace, &corev1.SecretList{}, nil},
			InventoryList{"Service", namespace, &corev1.ServiceList{}, nil},
			InventoryList{"Role", namespace, &rbacv1.RoleList{}, nil},
			InventoryList{"RoleBinding", namespace, &rbacv1.RoleBindingList{}, nil},
			InventoryList{"NetworkPolicy", namespace, &networkingv1.NetworkPolicyList{}, nil},
			InventoryList{"Deployment", namespace, &appsv1.DeploymentList{}, nil},
			InventoryList{"ReplicaSet", namespace, &appsv1.ReplicaSetList{}, nil},
			InventoryList{"Pod", namespace, &corev1.PodList{}, nil},
		)
	}
	return lists
}

// ListNames returns the sorted object names of a list.
func ListNames(list client.ObjectList) ([]string, error) {
	items, err := meta.ExtractList(list)
	if err != nil {
		return nil, fmt.Errorf("extract list: %w", err)
	}
	names := []string{}
	for _, item := range items {
		accessor, err := meta.Accessor(item)
		if err != nil {
			return nil, fmt.Errorf("access item: %w", err)
		}
		names = append(names, accessor.GetName())
	}
	slices.Sort(names)
	return names, nil
}

// ListIdentities returns kind-qualified identity and resourceVersion tuples.
func ListIdentities(list client.ObjectList) ([]string, error) {
	items, err := meta.ExtractList(list)
	if err != nil {
		return nil, fmt.Errorf("extract list: %w", err)
	}
	out := []string{}
	for _, item := range items {
		accessor, err := meta.Accessor(item)
		if err != nil {
			return nil, fmt.Errorf("access item: %w", err)
		}
		out = append(out, fmt.Sprintf("%T/%s/%s/%s/%s", item, accessor.GetNamespace(), accessor.GetName(), accessor.GetUID(), accessor.GetResourceVersion()))
	}
	return out, nil
}
