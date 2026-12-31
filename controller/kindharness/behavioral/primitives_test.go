//go:build kindharness

package behavioral

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

// harness-row: token-usability-boundary
// Token usability boundary.
func TestTokenUsabilityBoundary(t *testing.T) {
	createNamespace(t, harnesskit.FixtureNamespace)
	count := 1
	if _, err := ledger(t).Append(t.Context(), auditcompare.Expectation{
		ID: "token-boundary-pod-create", Kind: auditcompare.KindExact, MatchType: auditcompare.MatchAudit403,
		Identity: "system:serviceaccount:unguard:kimera-runner-api-observer", Verb: "create", Resource: "pods", Namespace: unguard, Count: &count,
	}); err != nil {
		t.Fatal(err)
	}
	pod := harnesskit.ProbePod(unguard, "token-boundary-api-probe", probeImage(t), "api-probe", unguard)
	automount := true
	pod.Spec.ServiceAccountName, pod.Spec.AutomountServiceAccountToken = "kimera-runner-api-observer", &automount
	created := must[*corev1.Pod](t)(suite.Runtime.CreatePod(t.Context(), suite.Admin, pod))
	defer deletePod(t, unguard, created.Name)
	done, logs := waitFinished(t, created)
	if done.Status.Phase != corev1.PodSucceeded || strings.TrimSpace(logs) != "list=200 create=403" {
		t.Fatalf("phase %s logs %q", done.Status.Phase, logs)
	}
}

const netNamespace = "kimera-it-netpol"

func workers(t *testing.T) (string, string) {
	t.Helper()
	state := must[*harnesskit.State](t)(suite.State())
	return state.ClusterName + "-worker", state.ClusterName + "-worker2"
}

func server(t *testing.T, client *harnesskit.Clients, pod *corev1.Pod) *corev1.Pod {
	t.Helper()
	pod.Spec.Containers[0].ReadinessProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt32(8080)}}, PeriodSeconds: 1}
	created := must[*corev1.Pod](t)(suite.Runtime.CreatePod(t.Context(), client, pod))
	return must[*corev1.Pod](t)(harnesskit.WaitPod(t.Context(), suite.Admin, created.Namespace, created.Name, time.Minute, harnesskit.Ready))
}

// attempt runs one connect pod and reports whether it connected.
func attempt(t *testing.T, client *harnesskit.Clients, pod *corev1.Pod) (bool, *corev1.Pod) {
	t.Helper()
	created := must[*corev1.Pod](t)(suite.Runtime.CreatePod(t.Context(), client, pod))
	defer deletePod(t, created.Namespace, created.Name)
	done, logs := waitFinished(t, created)
	connected := done.Status.Phase == corev1.PodSucceeded && strings.TrimSpace(logs) == "connected"
	if !connected && !strings.Contains(logs, "connect failed") {
		t.Fatalf("probe did not attempt a connection: %s %q", done.Status.Phase, logs)
	}
	return connected, done
}

// expect polls fresh connect pods until reachability matches, bounded 30s of attempts.
func expect(t *testing.T, client *harnesskit.Clients, want bool, build func(i int) *corev1.Pod) *corev1.Pod {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for i := 0; ; i++ {
		connected, pod := attempt(t, client, build(i))
		if connected == want {
			return pod
		}
		if time.Now().After(deadline) {
			t.Fatalf("connectivity stayed %v for 30s", connected)
		}
	}
}

type networkPair struct {
	first, second string
	suffix        string
	image         string
	target        *corev1.Pod
	baseline      *corev1.Pod
}

func newNetworkPair(t *testing.T) *networkPair {
	t.Helper()
	createNamespace(t, netNamespace)
	first, second := workers(t)
	pair := &networkPair{first: first, second: second, suffix: strconv.FormatInt(time.Now().UnixNano()%1e9, 36), image: probeImage(t)}
	targetPod := harnesskit.ProbePod(netNamespace, "target-"+pair.suffix, pair.image, "serve", "8080")
	targetPod.Spec.NodeName, targetPod.Labels = first, map[string]string{"role": "target"}
	pair.target = server(t, suite.Admin, targetPod)
	t.Cleanup(func() { deletePod(t, netNamespace, pair.target.Name) })
	pair.baseline = expect(t, suite.Admin, true, pair.client("baseline"))
	return pair
}

func (p *networkPair) client(stage string) func(int) *corev1.Pod {
	return func(i int) *corev1.Pod {
		pod := harnesskit.ProbePod(netNamespace, fmt.Sprintf("%s-%s-%d", stage, p.suffix, i), p.image, "connect", p.target.Status.PodIP+":8080")
		pod.Spec.NodeName, pod.Labels = p.second, map[string]string{"role": "client"}
		return pod
	}
}

func (p *networkPair) apply(t *testing.T, policy *networkingv1.NetworkPolicy) {
	t.Helper()
	policies := suite.Admin.Kube.NetworkingV1().NetworkPolicies(netNamespace)
	must[*networkingv1.NetworkPolicy](t)(policies.Create(t.Context(), policy, metav1.CreateOptions{}))
	t.Cleanup(func() {
		if err := policies.Delete(context.Background(), policy.Name, metav1.DeleteOptions{}); err != nil {
			t.Error(err)
		}
	})
}

func (p *networkPair) applyDefaultDeny(t *testing.T) {
	t.Helper()
	both := []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress}
	p.apply(t, &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "deny-" + p.suffix}, Spec: networkingv1.NetworkPolicySpec{PolicyTypes: both}})
}

func (p *networkPair) applyAllowPair(t *testing.T) {
	t.Helper()
	selector := func(role string) *metav1.LabelSelector {
		return &metav1.LabelSelector{MatchLabels: map[string]string{"role": role}}
	}
	both := []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress}
	p.apply(t, &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "allow-egress-" + p.suffix}, Spec: networkingv1.NetworkPolicySpec{
		PodSelector: *selector("client"), PolicyTypes: both[1:], Egress: []networkingv1.NetworkPolicyEgressRule{{To: []networkingv1.NetworkPolicyPeer{{PodSelector: selector("target")}}}}}})
	p.apply(t, &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "allow-ingress-" + p.suffix}, Spec: networkingv1.NetworkPolicySpec{
		PodSelector: *selector("target"), PolicyTypes: both[:1], Ingress: []networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{{PodSelector: selector("client")}}}}}})
}

func assertClientNode(t *testing.T, pair *networkPair, pod *corev1.Pod) {
	t.Helper()
	if pod.Spec.NodeName != pair.second || pair.target.Spec.NodeName != pair.first || pair.first == pair.second {
		t.Fatalf("pair not cross-node: pod %s target %s workers %s/%s", pod.Spec.NodeName, pair.target.Spec.NodeName, pair.first, pair.second)
	}
}

// harness-row: networkpolicy-dataplane-deny
// NetworkPolicy dataplane deny.
func TestNetworkPolicyDefaultDeny(t *testing.T) {
	pair := newNetworkPair(t)
	pair.applyDefaultDeny(t)
	denied := expect(t, suite.Admin, false, pair.client("denied"))
	assertClientNode(t, pair, denied)
}

// harness-row: networkpolicy-dataplane-allow
// NetworkPolicy dataplane allow.
func TestNetworkPolicyAllowPair(t *testing.T) {
	pair := newNetworkPair(t)
	pair.applyDefaultDeny(t)
	denied := expect(t, suite.Admin, false, pair.client("denied-before-allow"))
	assertClientNode(t, pair, denied)
	pair.applyAllowPair(t)
	allowed := expect(t, suite.Admin, true, pair.client("allowed"))
	assertClientNode(t, pair, allowed)
}

// harness-row: cross-node-placement
// Cross-node placement composition.
func TestNetworkPolicyCrossNodePlacement(t *testing.T) {
	pair := newNetworkPair(t)
	assertClientNode(t, pair, pair.baseline)
}

// labelled builds the run-labelled scaffolding pod the controller identity submits.
func labelled(t *testing.T, name string, args ...string) *corev1.Pod {
	t.Helper()
	pod := harnesskit.ProbePod(unguard, name, probeImage(t), args...)
	pod.Labels = map[string]string{runexec.LabelRunID: uuid(t), runexec.LabelOperationID: uuid(t)}
	pod.Spec.ServiceAccountName = "kimera-runner-connectivity-probe"
	return pod
}

func execInPod(t *testing.T, pod *corev1.Pod, command ...string) string {
	t.Helper()
	out, err := tryExec(t.Context(), t, pod, command...)
	if err != nil {
		t.Fatalf("exec in %s: %v", pod.Name, err)
	}
	return out
}

// tryExec runs a command in the pod's container through CRI on its node.
func tryExec(ctx context.Context, t *testing.T, pod *corev1.Pod, command ...string) (string, error) {
	t.Helper()
	_, id, ok := strings.Cut(pod.Status.ContainerStatuses[0].ContainerID, "://")
	if !ok {
		t.Fatalf("container id of %s missing", pod.Name)
	}
	out, err := suite.Tools.Run(ctx, nil, "docker", append([]string{"exec", pod.Spec.NodeName, "crictl", "exec", id}, command...)...)
	return strings.TrimSpace(string(out)), err
}

// harness-row: runner-isolation-policy-installed
// Runner-isolation policy as installed.
func TestRunnerIsolationPolicy(t *testing.T) {
	createNamespace(t, harnesskit.FixtureNamespace)
	suffix := strconv.FormatInt(time.Now().Unix(), 36)
	target := server(t, suite.Admin, harnesskit.ProbePod(unguard, "runner-isolation-target-"+suffix, probeImage(t), "serve", "8080"))
	defer deletePod(t, unguard, target.Name)
	labelledServer := server(t, controller(t), labelled(t, "runner-isolation-labelled-server-"+suffix, "serve", "8080"))
	defer deletePod(t, unguard, labelledServer.Name)
	apiserver := must[*corev1.Service](t)(suite.Admin.Kube.CoreV1().Services("default").Get(t.Context(), "kubernetes", metav1.GetOptions{}))

	unlabelled := func(name, destination string) func(int) *corev1.Pod {
		return func(i int) *corev1.Pod {
			return harnesskit.ProbePod(unguard, fmt.Sprintf("%s-%s-%d", name, suffix, i), probeImage(t), "connect", destination)
		}
	}
	destinations := map[string]string{"target": target.Status.PodIP + ":8080", "apiserver": apiserver.Spec.ClusterIP + ":443"}
	for name, destination := range destinations {
		// Positive control first: an unlabelled pod must reach the same destination.
		t.Run("unlabelled reaches "+name, func(t *testing.T) {
			expect(t, suite.Admin, true, unlabelled("runner-isolation-unlabelled-"+name, destination))
		})
	}
	self := labelledServer.Status.PodIP + ":8080"
	if got := execInPod(t, labelledServer, "/probe", "connect", self); got != "connected" {
		t.Fatalf("labelled server not listening before: %q", got)
	}
	// kindnet programs a new pod asynchronously, so egress is polled from the running pod.
	for name, destination := range destinations {
		t.Run("labelled cannot reach "+name, func(t *testing.T) {
			if err := harnesskit.Poll(t.Context(), 30*time.Second, time.Second, func(ctx context.Context) (bool, error) {
				out, err := tryExec(ctx, t, labelledServer, "/probe", "connect", destination)
				if err != nil && strings.Contains(err.Error(), "connect failed") {
					return true, nil
				}
				return false, fmt.Errorf("output %q error %v", out, err)
			}); err != nil {
				t.Fatalf("run-labelled pod not isolated: %v", err)
			}
		})
	}
	t.Run("labelled cannot be reached", func(t *testing.T) {
		expect(t, suite.Admin, false, unlabelled("runner-isolation-to-labelled", self))
	})
	if got := execInPod(t, labelledServer, "/probe", "connect", self); got != "connected" {
		t.Fatalf("labelled server not listening after: %q", got)
	}
	after := must[*corev1.Pod](t)(suite.Admin.Kube.CoreV1().Pods(unguard).Get(t.Context(), labelledServer.Name, metav1.GetOptions{}))
	if after.UID != labelledServer.UID || len(after.Status.ContainerStatuses) != 1 || after.Status.ContainerStatuses[0].RestartCount != 0 {
		t.Fatalf("labelled server changed: %+v", after.Status)
	}
}
