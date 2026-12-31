package credclosure

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
)

type obj = map[string]any

var testParams = Params{
	Image:         "docker.io/library/kimera-operator@sha256:" + strings.Repeat("a", 64),
	KubeSystemUID: "11111111-1111-1111-1111-111111111111",
	UnguardUID:    "22222222-2222-2222-2222-222222222222",
}

var wantKeys = []string{
	"KIMERA_APPROVAL_AWAIT_TIMEOUT", "KIMERA_APPROVAL_NONCE_RETENTION", "KIMERA_BREAKER_CALL_TIMEOUT",
	"KIMERA_BREAKER_FAILURE_THRESHOLD", "KIMERA_BREAKER_HALF_OPEN_PROBES", "KIMERA_BREAKER_OPEN_DURATION",
	"KIMERA_CLEANUP_RETRY_WINDOW", "KIMERA_CLUSTER_UID", "KIMERA_EMERGENCY_CONTROL_NAME",
	"KIMERA_MANAGED_NAMESPACES", "KIMERA_MAX_CONCURRENCY", "KIMERA_MAX_MUTATIONS", "KIMERA_MAX_OPERATIONS",
	"KIMERA_MAX_WALL_CLOCK_SECONDS", "KIMERA_MUTATION_SLOTS", "KIMERA_OBSERVATION_WINDOW",
	"KIMERA_OPERATOR_NAMESPACE", "KIMERA_RECOVERY_RESUME_INTERVAL", "KIMERA_RUNNER_SERVICE_ACCOUNTS",
	"KIMERA_TRUST_BUNDLE_PATH",
}

func dockerfile(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../image/Dockerfile.operator")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func harness(t *testing.T) Build { return Build{Mode: HarnessBuild, Dockerfile: dockerfile(t)} }

func toObj(t *testing.T, v any) obj {
	t.Helper()
	u, err := runtime.DefaultUnstructuredConverter.ToUnstructured(v)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func desired(t *testing.T) obj { return toObj(t, Manifest(testParams)) }

func parse(t *testing.T, raw string) obj {
	t.Helper()
	var o obj
	if err := json.Unmarshal([]byte(raw), &o); err != nil {
		t.Fatal(err)
	}
	return o
}

func at(o any, path ...any) any {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			o = o.(obj)[k]
		case int:
			o = o.([]any)[k]
		}
	}
	return o
}

func m(o any, path ...any) obj { return at(o, path...).(obj) }

func set(o obj, value any, path ...any) {
	parent := at(o, path[:len(path)-1]...)
	switch k := path[len(path)-1].(type) {
	case string:
		parent.(obj)[k] = value
	case int:
		parent.([]any)[k] = value
	}
}

func appendAt(o obj, value any, path ...any) {
	list, _ := at(o, path...).([]any)
	set(o, append(list, value), path...)
}

func serviceAccount(t *testing.T) obj {
	return parse(t, `{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"kimera-controller","namespace":"kimera-system",
	"uid":"u","resourceVersion":"5","creationTimestamp":"2026-01-01T00:00:00Z"}}`)
}

func podDefaults(spec obj) {
	for k, v := range (obj{"restartPolicy": "Always", "terminationGracePeriodSeconds": int64(30), "dnsPolicy": "ClusterFirst",
		"schedulerName": "default-scheduler", "serviceAccount": "kimera-controller"}) {
		spec[k] = v
	}
	c := m(spec, "containers", 0)
	c["terminationMessagePath"] = "/dev/termination-log"
	c["terminationMessagePolicy"] = "File"
	c["resources"] = obj{}
}

func liveDeployment(t *testing.T, minor int) obj {
	d := desired(t)
	meta := m(d, "metadata")
	meta["uid"], meta["resourceVersion"], meta["generation"] = "u", "12", int64(1)
	meta["creationTimestamp"] = "2026-01-01T00:00:00Z"
	meta["annotations"] = obj{"deployment.kubernetes.io/revision": "1"}
	meta["managedFields"] = []any{obj{"manager": "harnessctl"}}
	set(d, int64(10), "spec", "revisionHistoryLimit")
	set(d, int64(600), "spec", "progressDeadlineSeconds")
	podDefaults(m(d, "spec", "template", "spec"))
	status := obj{"observedGeneration": int64(1), "replicas": int64(1), "updatedReplicas": int64(1),
		"readyReplicas": int64(1), "availableReplicas": int64(1), "conditions": []any{obj{"type": "Available", "status": "True"}}}
	if minor >= 35 {
		status["terminatingReplicas"] = int64(0)
	}
	d["status"] = status
	return d
}

func livePod(t *testing.T, minor int) obj {
	d := desired(t)
	spec := m(d, "spec", "template", "spec")
	podDefaults(spec)
	spec["nodeName"], spec["priority"], spec["preemptionPolicy"] = "node", int64(0), "PreemptLowerPriority"
	var tolerations []any
	for _, key := range []string{"node.kubernetes.io/not-ready", "node.kubernetes.io/unreachable"} {
		tolerations = append(tolerations, obj{"key": key, "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": int64(300)})
	}
	spec["tolerations"] = tolerations
	meta := obj{"name": "kimera-operator-abc12-xyz34", "generateName": "kimera-operator-abc12-", "namespace": "kimera-system",
		"uid": "u", "resourceVersion": "20", "creationTimestamp": "2026-01-01T00:00:00Z",
		"labels": obj{"app.kubernetes.io/name": "kimera-operator", "pod-template-hash": "abc12"},
		"ownerReferences": []any{obj{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "kimera-operator-abc12",
			"uid": "u", "controller": true, "blockOwnerDeletion": true}}}
	cs := obj{"name": "operator", "ready": true, "restartCount": int64(0), "containerID": "containerd://x"}
	status := obj{"phase": "Running", "conditions": []any{}, "hostIP": "10.0.0.1", "podIP": "10.244.0.2",
		"podIPs": []any{obj{"ip": "10.244.0.2"}}, "startTime": "2026-01-01T00:00:00Z", "qosClass": "BestEffort",
		"containerStatuses": []any{cs}, "hostIPs": []any{obj{"ip": "10.0.0.1"}}}
	if minor >= 35 {
		meta["generation"] = int64(1)
		status["observedGeneration"] = int64(1)
		cs["resources"] = obj{}
		cs["user"] = obj{"linux": obj{"uid": int64(65532)}}
	}
	return obj{"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": spec, "status": status}
}

var (
	spec      = []any{"spec", "template", "spec"}
	container = []any{"spec", "template", "spec", "containers", 0}
)

func p(base []any, more ...any) []any { return append(slices.Clone(base), more...) }

func TestTerminationGraceAPIDefaultControl(t *testing.T) {
	t.Run("manifest leaves grace to API defaulting", func(t *testing.T) {
		if grace := Manifest(testParams).Spec.Template.Spec.TerminationGracePeriodSeconds; grace != nil {
			t.Fatalf("termination grace = %v", *grace)
		}
	})
	t.Run("API-default thirty accepted", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			desired func(obj)
		}{
			{"omitted desired", func(o obj) { delete(m(o, spec...), "terminationGracePeriodSeconds") }},
			{"explicit desired thirty", func(o obj) { set(o, int64(30), p(spec, "terminationGracePeriodSeconds")...) }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				d := desired(t)
				tc.desired(d)
				live := liveDeployment(t, 35)
				set(live, int64(30), p(spec, "terminationGracePeriodSeconds")...)
				pod := livePod(t, 35)
				set(pod, int64(30), "spec", "terminationGracePeriodSeconds")
				if _, err := VerifyLive(d, live, pod, serviceAccount(t), testParams, harness(t)); err != nil {
					t.Fatal(err)
				}
			})
		}
	})
}

func TestOperatorDeploymentCredentialClosureControl(t *testing.T) {
	static, err := StaticProjection(harness(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Run("projection shape", func(t *testing.T) {
		got := parse(t, string(static))
		keys := []string{}
		for k := range got {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		want := []string{"container", "environment", "imageBuildClosure", "pod", "schemaVersion", "serviceAccount",
			"systemEnvironmentKeys", "volumeMounts", "volumes"}
		if !slices.Equal(keys, want) {
			t.Fatalf("keys %v", keys)
		}
		for _, s := range []string{
			`"schemaVersion":"kimera-kindharness/operator-deployment-credential/v1"`, `"defaultMode":292`,
			`"imagePullPolicy":"Never"`, `"args":[]`, `"envFrom":[]`, `"automountServiceAccountToken":false`,
			`"enableServiceLinks":false`, `"mode":"harness-build"`, `"expirationSeconds":3600`, `"audience":"absent"`,
			`"unguard={unguard-uid}"`, `"{kube-system-uid}"`,
		} {
			if !strings.Contains(string(static), s) {
				t.Errorf("projection lacks %s: %s", s, static)
			}
		}
		for _, s := range []string{testParams.KubeSystemUID, testParams.UnguardUID, "sha256:aaaa"} {
			if strings.Contains(string(static), s) {
				t.Errorf("projection carries runtime value %s", s)
			}
		}
	})
	t.Run("manifest environment loads", func(t *testing.T) {
		env := map[string]string{}
		for _, e := range Manifest(testParams).Spec.Template.Spec.Containers[0].Env {
			if e.ValueFrom != nil {
				t.Fatal("valueFrom")
			}
			env[e.Name] = e.Value
		}
		keys := []string{}
		for k := range env {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		if !slices.Equal(keys, wantKeys) {
			t.Fatalf("keys %v", keys)
		}
		if env["KIMERA_RECOVERY_RESUME_INTERVAL"] != "10m" {
			t.Fatalf("recovery interval = %q", env["KIMERA_RECOVERY_RESUME_INTERVAL"])
		}
		cfg, err := operatorconfig.Load(nil, func(k string) string { return env[k] })
		if err != nil {
			t.Fatal(err)
		}
		if cfg.ClusterUID != testParams.KubeSystemUID || cfg.ManagedNamespaces[0].UID != testParams.UnguardUID {
			t.Fatal("identity not rendered")
		}
		name, key := TrustBundleRef()
		if name != "kimera-trust-bundle" || key != "bundle.json" {
			t.Fatal(name, key)
		}
	})
	for _, minor := range []int{30, 35} {
		got, err := VerifyLive(desired(t), liveDeployment(t, minor), livePod(t, minor), serviceAccount(t), testParams, harness(t))
		if err != nil {
			t.Fatalf("1.%d: %v", minor, err)
		}
		if !bytes.Equal(got, static) {
			t.Fatalf("1.%d: %s", minor, got)
		}
	}

	volumes := p(spec, "volumes")
	mounts := p(container, "volumeMounts")
	token := p(volumes, 1, "projected", "sources", 0, "serviceAccountToken")
	mutations := map[string]func(obj){
		"env expansion": func(o obj) { set(o, "$(HOSTNAME)", p(container, "env", 0, "value")...) },
		"valueFrom": func(o obj) {
			set(o, obj{"fieldRef": obj{"fieldPath": "metadata.uid"}}, p(container, "env", 0, "valueFrom")...)
		},
		"envFrom":           func(o obj) { set(o, []any{obj{"secretRef": obj{"name": "s"}}}, p(container, "envFrom")...) },
		"kubeconfig arg":    func(o obj) { set(o, []any{"--kubeconfig=/k"}, p(container, "args")...) },
		"secret volume":     func(o obj) { appendAt(o, obj{"name": "s", "secret": obj{"secretName": "s"}}, volumes...) },
		"hostPath volume":   func(o obj) { appendAt(o, obj{"name": "h", "hostPath": obj{"path": "/"}}, volumes...) },
		"emptyDir replaces": func(o obj) { set(o, obj{"name": "trust-bundle", "emptyDir": obj{}}, p(volumes, 0)...) },
		"downwardAPI source": func(o obj) {
			appendAt(o, obj{"downwardAPI": obj{}}, p(volumes, 1, "projected", "sources")...)
		},
		"kubeconfig mount": func(o obj) {
			appendAt(o, obj{"name": "trust-bundle", "mountPath": "/.kube/config", "readOnly": true}, mounts...)
		},
		"writable root":        func(o obj) { set(o, false, p(container, "securityContext", "readOnlyRootFilesystem")...) },
		"privilege escalation": func(o obj) { set(o, true, p(container, "securityContext", "allowPrivilegeEscalation")...) },
		"capability add":       func(o obj) { set(o, []any{"NET_ADMIN"}, p(container, "securityContext", "capabilities", "add")...) },
		"privileged":           func(o obj) { set(o, true, p(container, "securityContext", "privileged")...) },
		"extra container":      func(o obj) { appendAt(o, obj{"name": "x", "image": "y"}, p(spec, "containers")...) },
		"init container":       func(o obj) { set(o, []any{obj{"name": "x"}}, p(spec, "initContainers")...) },
		"ephemeral container":  func(o obj) { set(o, []any{obj{"name": "x"}}, p(spec, "ephemeralContainers")...) },
		"lifecycle":            func(o obj) { set(o, obj{}, p(container, "lifecycle")...) },
		"startup probe":        func(o obj) { set(o, obj{}, p(container, "startupProbe")...) },
		"readiness probe":      func(o obj) { set(o, obj{}, p(container, "readinessProbe")...) },
		"liveness probe":       func(o obj) { set(o, obj{}, p(container, "livenessProbe")...) },
		"host port":            func(o obj) { set(o, []any{obj{"hostPort": int64(1)}}, p(container, "ports")...) },
		"second sa projection": func(o obj) {
			appendAt(o, obj{"serviceAccountToken": obj{"path": "token2"}}, p(volumes, 1, "projected", "sources")...)
		},
		"token path": func(o obj) { set(o, "t", p(token, "path")...) },
		"ca path": func(o obj) {
			set(o, "c", p(volumes, 1, "projected", "sources", 1, "configMap", "items", 0, "path")...)
		},
		"expiration":        func(o obj) { set(o, int64(7200), p(token, "expirationSeconds")...) },
		"audience":          func(o obj) { set(o, "vault", p(token, "audience")...) },
		"extra item":        func(o obj) { appendAt(o, obj{"key": "k", "path": "k"}, p(volumes, 0, "configMap", "items")...) },
		"item mode":         func(o obj) { set(o, int64(511), p(volumes, 0, "configMap", "items", 0, "mode")...) },
		"optional":          func(o obj) { set(o, false, p(volumes, 0, "configMap", "optional")...) },
		"default mode":      func(o obj) { set(o, int64(420), p(volumes, 0, "configMap", "defaultMode")...) },
		"trust mount":       func(o obj) { set(o, "/tmp", p(mounts, 0, "mountPath")...) },
		"sub path":          func(o obj) { set(o, "x", p(mounts, 0, "subPath")...) },
		"propagation":       func(o obj) { set(o, "Bidirectional", p(mounts, 0, "mountPropagation")...) },
		"volume order":      func(o obj) { v := at(o, volumes...).([]any); v[0], v[1] = v[1], v[0] },
		"pull policy":       func(o obj) { set(o, "Always", p(container, "imagePullPolicy")...) },
		"image":             func(o obj) { set(o, "other@sha256:"+strings.Repeat("b", 64), p(container, "image")...) },
		"command":           func(o obj) { set(o, []any{"/sh"}, p(container, "command")...) },
		"automount":         func(o obj) { set(o, true, p(spec, "automountServiceAccountToken")...) },
		"automount absent":  func(o obj) { delete(m(o, spec...), "automountServiceAccountToken") },
		"service links":     func(o obj) { set(o, true, p(spec, "enableServiceLinks")...) },
		"service account":   func(o obj) { set(o, "default", p(spec, "serviceAccountName")...) },
		"termination grace": func(o obj) { set(o, int64(45), p(spec, "terminationGracePeriodSeconds")...) },
		"pull secrets":      func(o obj) { set(o, []any{obj{"name": "s"}}, p(spec, "imagePullSecrets")...) },
		"share process":     func(o obj) { set(o, false, p(spec, "shareProcessNamespace")...) },
		"host network":      func(o obj) { set(o, true, p(spec, "hostNetwork")...) },
		"host pid":          func(o obj) { set(o, true, p(spec, "hostPID")...) },
		"host ipc":          func(o obj) { set(o, true, p(spec, "hostIPC")...) },
		"non root":          func(o obj) { set(o, false, p(spec, "securityContext", "runAsNonRoot")...) },
		"seccomp":           func(o obj) { set(o, "Unconfined", p(spec, "securityContext", "seccompProfile", "type")...) },
		"unmodeled":         func(o obj) { set(o, "x", p(spec, "runtimeClassName")...) },
		"unmodeled empty":   func(o obj) { set(o, obj{}, p(spec, "overhead")...) },
		"replicas":          func(o obj) { set(o, int64(2), "spec", "replicas") },
		"strategy":          func(o obj) { set(o, "RollingUpdate", "spec", "strategy", "type") },
		"selector":          func(o obj) { set(o, "x", "spec", "selector", "matchLabels", "app.kubernetes.io/name") },
		"annotation":        func(o obj) { set(o, obj{"a": "b"}, "spec", "template", "metadata", "annotations") },
	}
	for _, key := range []string{"KUBECONFIG", "HOME", "KUBERNETES_SERVICE_HOST", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
		"http_proxy", "https_proxy", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "GODEBUG", "GOMAXPROCS"} {
		mutations["env "+key] = func(o obj) { appendAt(o, obj{"name": key, "value": "v"}, p(container, "env")...) }
	}
	for i, key := range wantKeys {
		mutations["missing "+key] = func(o obj) {
			env := at(o, p(container, "env")...).([]any)
			set(o, slices.Delete(slices.Clone(env), i, i+1), p(container, "env")...)
		}
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			d, l := desired(t), liveDeployment(t, 35)
			mutate(d)
			mutate(l)
			for what, pair := range map[string][2]obj{"desired": {d, liveDeployment(t, 35)}, "live": {desired(t), l}} {
				if _, err := VerifyLive(pair[0], pair[1], livePod(t, 35), serviceAccount(t), testParams, harness(t)); err == nil {
					t.Errorf("%s accepted", what)
				}
			}
			got, err := ProjectDesired(d, serviceAccount(t), testParams, harness(t))
			if err == nil && bytes.Equal(got, static) {
				t.Error("projection unchanged")
			}
		})
	}
	t.Run("projected value mutations change the encoding", func(t *testing.T) {
		for _, name := range []string{"token path", "ca path", "expiration", "audience", "extra item", "trust mount", "pull policy"} {
			d := desired(t)
			mutations[name](d)
			got, err := ProjectDesired(d, serviceAccount(t), testParams, harness(t))
			if err != nil || bytes.Equal(got, static) {
				t.Errorf("%s: err=%v", name, err)
			}
		}
	})
	t.Run("live pod and service account", func(t *testing.T) {
		pods := map[string]func(obj){
			"injected volume": func(o obj) { appendAt(o, obj{"name": "kube-api-access-x", "projected": obj{}}, "spec", "volumes") },
			"ephemeral":       func(o obj) { set(o, []any{obj{"name": "d"}}, "spec", "ephemeralContainers") },
			"annotation":      func(o obj) { set(o, obj{"a": "b"}, "metadata", "annotations") },
			"toleration":      func(o obj) { appendAt(o, obj{"operator": "Exists"}, "spec", "tolerations") },
			"owner":           func(o obj) { set(o, "DaemonSet", "metadata", "ownerReferences", 0, "kind") },
			"name":            func(o obj) { set(o, "other", "metadata", "name") },
			"status":          func(o obj) { set(o, "x", "status", "surprise") },
			"restart policy":  func(o obj) { set(o, "Never", "spec", "restartPolicy") },
		}
		for name, mutate := range pods {
			pod := livePod(t, 30)
			mutate(pod)
			if _, err := VerifyLive(desired(t), liveDeployment(t, 30), pod, serviceAccount(t), testParams, harness(t)); err == nil {
				t.Errorf("pod %s accepted", name)
			}
		}
		for name, mutate := range map[string]func(obj){
			"secrets":      func(o obj) { o["secrets"] = []any{obj{"name": "s"}} },
			"pull secrets": func(o obj) { o["imagePullSecrets"] = []any{obj{"name": "s"}} },
			"automount":    func(o obj) { o["automountServiceAccountToken"] = false },
			"name":         func(o obj) { set(o, "default", "metadata", "name") },
			"annotation":   func(o obj) { set(o, obj{"a": "b"}, "metadata", "annotations") },
		} {
			sa := serviceAccount(t)
			mutate(sa)
			if _, err := VerifyLive(desired(t), liveDeployment(t, 30), livePod(t, 30), sa, testParams, harness(t)); err == nil {
				t.Errorf("service account %s accepted", name)
			}
		}
		other := testParams
		other.UnguardUID = "33333333-3333-3333-3333-333333333333"
		if _, err := VerifyLive(desired(t), liveDeployment(t, 30), livePod(t, 30), serviceAccount(t), other, harness(t)); err == nil {
			t.Error("stale identity accepted")
		}
	})
	t.Run("image build closure", func(t *testing.T) {
		base := string(dockerfile(t))
		for name, text := range map[string]string{
			"env":       strings.Replace(base, "USER", "ENV A=b\nUSER", 1),
			"extra":     base + "LABEL a=b\n",
			"base":      strings.Replace(base, "scratch", "alpine", 1),
			"user":      strings.Replace(base, "65532", "0", 1),
			"order":     "USER 65532\nFROM scratch\nCOPY /kimera-operator /kimera-operator\nENTRYPOINT [\"/kimera-operator\"]\n",
			"directive": "# escape=`\n" + base,
			"empty":     "",
		} {
			if _, err := StaticProjection(Build{Mode: HarnessBuild, Dockerfile: []byte(text)}); err == nil {
				t.Errorf("%s accepted", name)
			}
		}
		changed, err := StaticProjection(Build{Mode: HarnessBuild, Dockerfile: []byte(base + "\n")})
		if err != nil || bytes.Equal(changed, static) {
			t.Errorf("digest mutation: %v", err)
		}
		external, err := StaticProjection(Build{Mode: ExternalUnproven})
		if err != nil || !strings.Contains(string(external), `"imageBuildClosure":{"mode":"external-unproven"}`) {
			t.Errorf("external: %v %s", err, external)
		}
		if _, err := StaticProjection(Build{}); err == nil {
			t.Error("empty mode accepted")
		}
	})
}

func kubernetesService() *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "kubernetes", Namespace: "default"},
		Spec:       corev1.ServiceSpec{ClusterIP: "10.96.0.1", Ports: []corev1.ServicePort{{Name: "https", Port: 443, Protocol: corev1.ProtocolTCP}}},
	}
}

func TestSystemEnvironment(t *testing.T) {
	got, err := SystemEnvironment(kubernetesService())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"KUBERNETES_PORT": "tcp://10.96.0.1:443", "KUBERNETES_PORT_443_TCP": "tcp://10.96.0.1:443",
		"KUBERNETES_PORT_443_TCP_ADDR": "10.96.0.1", "KUBERNETES_PORT_443_TCP_PORT": "443",
		"KUBERNETES_PORT_443_TCP_PROTO": "tcp", "KUBERNETES_SERVICE_HOST": "10.96.0.1",
		"KUBERNETES_SERVICE_PORT": "443", "KUBERNETES_SERVICE_PORT_HTTPS": "443",
	}
	if len(got) != len(want) {
		t.Fatal(got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s=%q", k, got[k])
		}
	}
	for name, mutate := range map[string]func(*corev1.Service){
		"two ports": func(s *corev1.Service) { s.Spec.Ports = append(s.Spec.Ports, s.Spec.Ports[0]) },
		"no ports":  func(s *corev1.Service) { s.Spec.Ports = nil },
		"port name": func(s *corev1.Service) { s.Spec.Ports[0].Name = "web" },
		"port":      func(s *corev1.Service) { s.Spec.Ports[0].Port = 6443 },
		"protocol":  func(s *corev1.Service) { s.Spec.Ports[0].Protocol = corev1.ProtocolUDP },
		"headless":  func(s *corev1.Service) { s.Spec.ClusterIP = "None" },
		"name":      func(s *corev1.Service) { s.Name = "other" },
		"namespace": func(s *corev1.Service) { s.Namespace = "other" },
	} {
		s := kubernetesService()
		mutate(s)
		if _, err := SystemEnvironment(s); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := SystemEnvironment(nil); err == nil {
		t.Error("nil accepted")
	}
}

func capture(t *testing.T) []string {
	t.Helper()
	system, err := SystemEnvironment(kubernetesService())
	if err != nil {
		t.Fatal(err)
	}
	entries := []string{"HOSTNAME=pod", "PATH=/usr/bin", "HOME=/"}
	for k, v := range system {
		entries = append(entries, k+"="+v)
	}
	for _, e := range Manifest(testParams).Spec.Template.Spec.Containers[0].Env {
		entries = append(entries, e.Name+"="+e.Value)
	}
	return entries
}

func nul(entries []string) []byte { return []byte(strings.Join(entries, "\x00") + "\x00") }

func TestVerifyProcessEnv(t *testing.T) {
	env := Manifest(testParams).Spec.Template.Spec.Containers[0].Env
	got, err := VerifyProcessEnv(nul(capture(t)), env, "10.96.0.1", "443")
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != "pass" || len(got.Keys) != 31 || !slices.IsSorted(got.Keys) {
		t.Fatal(got)
	}
	replace := func(key, entry string) []string {
		out := capture(t)
		i := slices.IndexFunc(out, func(e string) bool { return strings.HasPrefix(e, key+"=") })
		if entry == "" {
			return slices.Delete(out, i, i+1)
		}
		out[i] = entry
		return out
	}
	const secret = "s3cr3t"
	for name, data := range map[string][]byte{
		"missing":          nul(replace("PATH", "")),
		"missing operator": nul(replace("KIMERA_CLUSTER_UID", "")),
		"extra":            nul(append(capture(t), "HTTPS_PROXY="+secret)),
		"extra link":       nul(append(capture(t), "FOO_SERVICE_HOST="+secret)),
		"duplicate":        nul(append(capture(t), "PATH="+secret)),
		"no separator":     nul(append(capture(t), secret)),
		"empty key":        nul(append(capture(t), "="+secret)),
		"empty entry":      nul(append(capture(t), "")),
		"unterminated":     []byte(strings.Join(capture(t), "\x00")),
		"empty":            nil,
		"home":             nul(replace("HOME", "HOME=/root/"+secret)),
		"value":            nul(replace("KIMERA_MAX_MUTATIONS", "KIMERA_MAX_MUTATIONS="+secret)),
		"host":             nul(replace("KUBERNETES_SERVICE_HOST", "KUBERNETES_SERVICE_HOST="+secret)),
		"port":             nul(replace("KUBERNETES_SERVICE_PORT", "KUBERNETES_SERVICE_PORT="+secret)),
	} {
		got, err := VerifyProcessEnv(data, env, "10.96.0.1", "443")
		if err == nil || got.Verdict != "fail" {
			t.Errorf("%s accepted: %v", name, got.Verdict)
			continue
		}
		raw, _ := json.Marshal(got)
		if strings.Contains(string(raw)+err.Error(), secret) {
			t.Errorf("%s leaks a value: %s %v", name, raw, err)
		}
	}
}

func TestCheckCA(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckCA(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{nil, []byte("junk"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")})} {
		if CheckCA(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
