// Package credclosure owns the harness operator Deployment and its credential closure.
package credclosure

import (
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Pinned identity of the harness operator objects.
const (
	Namespace          = "kimera-system"
	Name               = "kimera-operator"
	ContainerName      = "operator"
	ServiceAccountName = "kimera-controller"
)

const (
	nameLabel         = "app.kubernetes.io/name"
	managedNamespace  = "unguard"
	binaryPath        = "/kimera-operator"
	trustVolume       = "trust-bundle"
	trustConfigMap    = "kimera-trust-bundle"
	trustKey          = "bundle.json"
	trustDir          = "/etc/kimera/trust"
	credentialVolume  = "service-account-credentials"
	credentialDir     = "/var/run/secrets/kubernetes.io/serviceaccount"
	rootCAConfigMap   = "kube-root-ca.crt"
	rootCAKey         = "ca.crt"
	tokenPath         = "token"
	tokenExpirySecond = 3600
	fileMode          = 0o444
)

// Params are the runtime values templated into the manifest.
type Params struct {
	Image         string // digest reference of the operator image
	KubeSystemUID string
	UnguardUID    string
}

// TrustBundleRef returns the trust-bundle ConfigMap name and key in Namespace.
func TrustBundleRef() (name, key string) { return trustConfigMap, trustKey }

// environment is the exact operator environment, sorted by name.
func environment(clusterUID, unguardUID string) []corev1.EnvVar {
	return []corev1.EnvVar{
		{Name: "KIMERA_APPROVAL_AWAIT_TIMEOUT", Value: "120s"},
		{Name: "KIMERA_APPROVAL_NONCE_RETENTION", Value: "1h"},
		{Name: "KIMERA_BREAKER_CALL_TIMEOUT", Value: "10s"},
		{Name: "KIMERA_BREAKER_FAILURE_THRESHOLD", Value: "5"},
		{Name: "KIMERA_BREAKER_HALF_OPEN_PROBES", Value: "1"},
		{Name: "KIMERA_BREAKER_OPEN_DURATION", Value: "30s"},
		{Name: "KIMERA_CLEANUP_RETRY_WINDOW", Value: "300s"},
		{Name: "KIMERA_CLUSTER_UID", Value: clusterUID},
		{Name: "KIMERA_EMERGENCY_CONTROL_NAME", Value: "global"},
		{Name: "KIMERA_MANAGED_NAMESPACES", Value: managedNamespace + "=" + unguardUID},
		{Name: "KIMERA_MAX_CONCURRENCY", Value: "2"},
		{Name: "KIMERA_MAX_MUTATIONS", Value: "16"},
		{Name: "KIMERA_MAX_OPERATIONS", Value: "8"},
		{Name: "KIMERA_MAX_WALL_CLOCK_SECONDS", Value: "600"},
		{Name: "KIMERA_MUTATION_SLOTS", Value: "1"},
		{Name: "KIMERA_OBSERVATION_WINDOW", Value: "120s"},
		{Name: "KIMERA_OPERATOR_NAMESPACE", Value: Namespace},
		{Name: "KIMERA_RECOVERY_RESUME_INTERVAL", Value: "10m"},
		{Name: "KIMERA_RUNNER_SERVICE_ACCOUNTS", Value: "api-observer=kimera-runner-api-observer," +
			"connectivity-probe=kimera-runner-connectivity-probe,boundary-probe=kimera-runner-boundary-probe," +
			"measurement=kimera-runner-measurement"},
		{Name: "KIMERA_TRUST_BUNDLE_PATH", Value: trustDir + "/" + trustKey},
	}
}

// Manifest renders the pinned single-replica operator Deployment.
func Manifest(p Params) *appsv1.Deployment {
	labels := func() map[string]string { return map[string]string{nameLabel: Name} }
	return &appsv1.Deployment{
		TypeMeta:   metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"},
		ObjectMeta: metav1.ObjectMeta{Name: Name, Namespace: Namespace, Labels: labels()},
		Spec: appsv1.DeploymentSpec{
			Replicas: ref[int32](1),
			Selector: &metav1.LabelSelector{MatchLabels: labels()},
			// Recreate: there is no leader election, so two operators must never overlap.
			Strategy: appsv1.DeploymentStrategy{Type: appsv1.RecreateDeploymentStrategyType},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels()},
				Spec:       podSpec(p),
			},
		},
	}
}

func podSpec(p Params) corev1.PodSpec {
	return corev1.PodSpec{
		ServiceAccountName:           ServiceAccountName,
		AutomountServiceAccountToken: ref(false),
		EnableServiceLinks:           ref(false),
		SecurityContext: &corev1.PodSecurityContext{
			RunAsNonRoot:   ref(true),
			SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
		},
		Containers: []corev1.Container{{
			Name:            ContainerName,
			Image:           p.Image,
			ImagePullPolicy: corev1.PullNever,
			Command:         []string{binaryPath},
			Args:            []string{},
			Env:             environment(p.KubeSystemUID, p.UnguardUID),
			SecurityContext: &corev1.SecurityContext{
				AllowPrivilegeEscalation: ref(false),
				ReadOnlyRootFilesystem:   ref(true),
				Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
			},
			VolumeMounts: []corev1.VolumeMount{
				{Name: trustVolume, MountPath: trustDir, ReadOnly: true},
				{Name: credentialVolume, MountPath: credentialDir, ReadOnly: true},
			},
		}},
		Volumes: []corev1.Volume{
			{Name: trustVolume, VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
				LocalObjectReference: corev1.LocalObjectReference{Name: trustConfigMap},
				DefaultMode:          ref[int32](fileMode),
				Items:                []corev1.KeyToPath{{Key: trustKey, Path: trustKey}},
			}}},
			{Name: credentialVolume, VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
				DefaultMode: ref[int32](fileMode),
				Sources: []corev1.VolumeProjection{
					{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Path: tokenPath, ExpirationSeconds: ref[int64](tokenExpirySecond)}},
					{ConfigMap: &corev1.ConfigMapProjection{
						LocalObjectReference: corev1.LocalObjectReference{Name: rootCAConfigMap},
						Items:                []corev1.KeyToPath{{Key: rootCAKey, Path: rootCAKey}},
					}},
				},
			}}},
		},
	}
}

func ref[T any](value T) *T { return &value }
