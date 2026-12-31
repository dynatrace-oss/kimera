package harnesskit

import (
	"fmt"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	kubescheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"

	evidencev1alpha1 "github.com/dynatrace-oss/kimera/controller/api/evidence/v1alpha1"
	remediationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/remediation/v1alpha1"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

// Version identifies harness traffic in audit userAgents.
const Version = "v1"

// ScaffoldingUserAgent attributes controller-identity harness traffic.
const ScaffoldingUserAgent = "kimera-kindharness/" + Version

// AdminUserAgent attributes out-of-scope cluster-admin harness traffic.
const AdminUserAgent = "kimera-kindharness-admin/" + Version

// Clients is a typed and a generic client over one explicit rest.Config.
type Clients struct {
	Config *rest.Config
	Kube   kubernetes.Interface
	Client client.WithWatch
}

// Scheme registers every type the harness reads or writes.
func Scheme() (*runtime.Scheme, error) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{kubescheme.AddToScheme, apiextensionsv1.AddToScheme, validationv1alpha1.AddToScheme, evidencev1alpha1.AddToScheme, remediationv1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			return nil, fmt.Errorf("register scheme: %w", err)
		}
	}
	return scheme, nil
}

// NewClients builds clients from one config.
func NewClients(config *rest.Config) (*Clients, error) {
	scheme, err := Scheme()
	if err != nil {
		return nil, err
	}
	kube, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("build typed client: %w", err)
	}
	generic, err := client.NewWithWatch(config, client.Options{Scheme: scheme})
	if err != nil {
		return nil, fmt.Errorf("build generic client: %w", err)
	}
	return &Clients{Config: config, Kube: kube, Client: generic}, nil
}

// AdminConfig loads only the explicit runtime kubeconfig; default loading rules are never used.
func (r Runtime) AdminConfig() (*rest.Config, error) {
	config, err := clientcmd.LoadFromFile(r.Kubeconfig())
	if err != nil {
		return nil, fmt.Errorf("load runtime kubeconfig: %w", err)
	}
	rc, err := clientcmd.NewNonInteractiveClientConfig(*config, config.CurrentContext, &clientcmd.ConfigOverrides{}, nil).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("build runtime client config: %w", err)
	}
	rc.UserAgent, rc.QPS, rc.Burst = AdminUserAgent, 50, 100
	return rc, nil
}

// AdminClients builds cluster-admin clients for this runtime.
func (r Runtime) AdminClients() (*Clients, error) {
	config, err := r.AdminConfig()
	if err != nil {
		return nil, err
	}
	return NewClients(config)
}
