package runreconcile

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

type EnvironmentFacts struct {
	ClusterUID string
	Namespaces []operatorconfig.NamespaceIdentity
}

type EnvironmentResolver struct {
	reader client.Reader
	config operatorconfig.Config
}

func NewEnvironmentResolver(reader client.Reader, config operatorconfig.Config) *EnvironmentResolver {
	return &EnvironmentResolver{reader: reader, config: config}
}

func (r *EnvironmentResolver) Resolve(ctx context.Context, names []string) (EnvironmentFacts, error) {
	kubeSystem := &corev1.Namespace{}
	if err := r.reader.Get(ctx, client.ObjectKey{Name: "kube-system"}, kubeSystem); err != nil {
		if apierrors.IsNotFound(err) {
			return EnvironmentFacts{}, invalidValidation("ClusterIdentityUnavailable", "The cluster identity namespace is unavailable.")
		}
		return EnvironmentFacts{}, fmt.Errorf("read kube-system namespace: %w", wrapAPIError(err, namespaceGetOperation("kube-system")))
	}
	if string(kubeSystem.UID) != r.config.ClusterUID {
		return EnvironmentFacts{}, invalidValidation("ClusterIdentityMismatch", "The live cluster identity does not match the operator profile.")
	}

	facts := EnvironmentFacts{ClusterUID: string(kubeSystem.UID), Namespaces: make([]operatorconfig.NamespaceIdentity, 0, len(names))}
	for _, name := range names {
		expected, managed := lookupManagedNamespace(r.config.ManagedNamespaces, name)
		if !managed {
			return EnvironmentFacts{}, invalidValidation("NamespaceNotManaged", "A target namespace is outside the managed operator profile.")
		}
		namespace := &corev1.Namespace{}
		err := r.reader.Get(ctx, client.ObjectKey{Name: name}, namespace)
		if apierrors.IsNotFound(err) {
			return EnvironmentFacts{}, invalidValidation("NamespaceMissing", "A managed target namespace is absent.")
		}
		if err != nil {
			return EnvironmentFacts{}, fmt.Errorf("read target namespace: %w", wrapAPIError(err, namespaceGetOperation(name)))
		}
		if string(namespace.UID) != expected.UID {
			return EnvironmentFacts{}, invalidValidation("NamespaceIdentityMismatch", "A live namespace identity does not match the operator profile.")
		}
		facts.Namespaces = append(facts.Namespaces, operatorconfig.NamespaceIdentity{Name: name, UID: string(namespace.UID)})
	}
	return facts, nil
}

func lookupManagedNamespace(namespaces []operatorconfig.NamespaceIdentity, name string) (operatorconfig.NamespaceIdentity, bool) {
	for _, namespace := range namespaces {
		if namespace.Name == name {
			return namespace, true
		}
	}
	return operatorconfig.NamespaceIdentity{}, false
}

func namespaceGetOperation(name string) permdeny.Operation {
	return permdeny.Operation{Verb: "get", Resource: "namespaces", Name: name}
}

func namespaceUIDs(facts EnvironmentFacts) []string {
	out := make([]string, 0, len(facts.Namespaces))
	for _, namespace := range facts.Namespaces {
		out = append(out, namespace.UID)
	}
	return out
}
