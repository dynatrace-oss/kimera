//go:build kindharness

package epilogue

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
	"github.com/dynatrace-oss/kimera/controller/internal/rbacgen"
	"github.com/dynatrace-oss/kimera/controller/kindharness/config"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
	"github.com/dynatrace-oss/kimera/controller/kindharness/settle"
)

const settleFloor = 90 * time.Second

// measuredSettle returns the pinned settle only when its digests match the tree under test.
func measuredSettle(state *harnesskit.State) (time.Duration, error) {
	pins, err := config.Load()
	if err != nil {
		return 0, err
	}
	if pins.AuditPostTerminationSettle == "" || pins.AuditPostTerminationSettleEvidence == "" {
		return 0, errors.New("no auditPostTerminationSettle pin with evidence")
	}
	if value, err := time.ParseDuration(pins.AuditPostTerminationSettle); err != nil || value < settleFloor {
		return 0, fmt.Errorf("pin %q below the %s floor: %v", pins.AuditPostTerminationSettle, settleFloor, err)
	}
	var clientGo struct {
		Digest string `json:"clientGoModuleContentDigest"`
	}
	if err := json.Unmarshal(state.ClientGoModuleResolution, &clientGo); err != nil {
		return 0, fmt.Errorf("decode client-go resolution: %w", err)
	}
	if _, _, err := pins.Resolve(state.KubernetesVersion); err != nil {
		return 0, err
	}
	entry := settle.PinEntry{Settle: pins.AuditPostTerminationSettle, Evidence: pins.AuditPostTerminationSettleEvidence, Digests: pins.AuditPostTerminationSettleDigests}
	decode := func(raw json.RawMessage) (any, error) {
		var value any
		if err := json.Unmarshal(raw, &value); err != nil {
			return nil, err
		}
		return value, nil
	}
	clientGoResolution, err := decode(state.ClientGoModuleResolution)
	if err != nil {
		return 0, fmt.Errorf("decode client-go resolution object: %w", err)
	}
	runtimeResolution, err := decode(state.ControllerRuntimeModuleResolution)
	if err != nil {
		return 0, fmt.Errorf("decode controller-runtime resolution object: %w", err)
	}
	apiServerResolution, err := decode(state.APIServerModuleResolution)
	if err != nil {
		return 0, fmt.Errorf("decode apiserver resolution object: %w", err)
	}
	return settle.VerifyPin(suite.Root, entry, settle.Evidence{
		Digests: settle.Digests{
			AdmissionInventory: state.AdmissionInventoryDigest, ControllerWriteInventory: state.ControllerWriteInventoryDigest,
			ClientGoContent: clientGo.Digest, ClientGoWriteSurface: state.ClientGoWriteSurfaceDigest,
			ControllerRuntimeContent: state.ControllerRuntimeModuleContentDigest, APIServerContent: state.APIServerModuleContentDigest,
		},
		Modules: settle.ModuleResolutions{ClientGo: clientGoResolution, ControllerRuntime: runtimeResolution, APIServer: apiServerResolution},
	})
}

// pollFamilies are the persistent write families of the controller.
func pollFamilies() []struct {
	list      client.ObjectList
	namespace string
} {
	type family = struct {
		list      client.ObjectList
		namespace string
	}
	return []family{
		{&validationv1alpha1.ValidationRunList{}, "kimera-system"},
		{&validationv1alpha1.ValidationApprovalList{}, "kimera-system"},
		{&validationv1alpha1.ApprovalNonceList{}, ""},
		{&validationv1alpha1.TargetQuarantineList{}, ""},
		{&validationv1alpha1.RunRecoveryRecordList{}, ""},
		{&validationv1alpha1.EmergencyControlList{}, ""},
		{&validationv1alpha1.OperationOutputList{}, "kimera-system"},
	}
}

func snapshot(ctx context.Context) (string, error) {
	entries := []string{}
	for _, family := range pollFamilies() {
		if err := suite.Admin.Client.List(ctx, family.list, client.InNamespace(family.namespace)); err != nil {
			return "", err
		}
		names, err := harnesskit.ListIdentities(family.list)
		if err != nil {
			return "", err
		}
		entries = append(entries, names...)
	}
	events, err := suite.Admin.Kube.CoreV1().Events("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return "", err
	}
	for _, e := range events.Items {
		if e.Source.Component == "kimera-validationrun" {
			entries = append(entries, "Event/"+e.Namespace+"/"+e.Name+"/"+string(e.UID)+"/"+e.ResourceVersion)
		}
	}
	for _, namespace := range []string{"kimera-system", "unguard"} {
		leases, err := suite.Admin.Kube.CoordinationV1().Leases(namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			return "", err
		}
		for _, l := range leases.Items {
			entries = append(entries, "Lease/"+namespace+"/"+l.Name+"/"+string(l.UID)+"/"+l.ResourceVersion)
		}
	}
	slices.Sort(entries)
	return fmt.Sprint(entries), nil
}

// stable requires three identical consecutive snapshots two seconds apart.
func stable(ctx context.Context, bound time.Duration) error {
	previous, same := "", 0
	return harnesskit.Poll(ctx, bound, 2*time.Second, func(ctx context.Context) (bool, error) {
		current, err := snapshot(ctx)
		if err != nil {
			return false, err
		}
		if current == previous {
			same++
		} else {
			previous, same = current, 1
		}
		if same >= 3 {
			return true, nil
		}
		return false, errors.New("persistent objects still changing")
	})
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := harnesskit.WriteFileAtomic(path, data); err != nil {
		t.Fatal(err)
	}
}

func shutdownOperator(t *testing.T) {
	t.Helper()
	ctx := t.Context()
	deployments := suite.Admin.Kube.AppsV1().Deployments("kimera-system")
	scale, err := deployments.GetScale(ctx, "kimera-operator", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	scale.Spec.Replicas = 0
	record := map[string]any{"method": "scale-to-zero", "requestedAt": time.Now().UTC(), "forcedDelete": false}
	if _, err := deployments.UpdateScale(ctx, "kimera-operator", scale, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	err = harnesskit.Poll(ctx, 90*time.Second, time.Second, func(ctx context.Context) (bool, error) {
		pods, err := suite.Admin.Kube.CoreV1().Pods("kimera-system").List(ctx, metav1.ListOptions{})
		if err != nil || len(pods.Items) != 0 {
			return false, fmt.Errorf("%d operator pods: %v", len(pods.Items), err)
		}
		return true, nil
	})
	record["zeroPodsAt"], record["controlledShutdownCompleted"] = time.Now().UTC(), err == nil
	encoded, encodeErr := json.Marshal(record)
	if err := errors.Join(err, encodeErr); err != nil {
		t.Fatal(err)
	}
	write(t, suite.Runtime.Artifact("operator-shutdown.json"), encoded)
}

// harness-row: audit-comparison-on-captured-log
// The comparison runs on the captured audit log; the row fails closed unless the
// measured pin matches the tree.
func TestAuditComparisonCleanRun(t *testing.T) {
	ctx := t.Context()
	state, err := suite.State()
	if err != nil {
		t.Fatal(err)
	}
	settle, pinErr := measuredSettle(state)
	if pinErr != nil {
		settle = settleFloor
		t.Errorf("unscored comparison: %v", pinErr)
	}
	// Step 2: quiescence canary while the operator is alive.
	if err := stable(ctx, time.Minute); err != nil {
		t.Errorf("quiescence: %v", err)
	}
	// Step 3: operator logs before shutdown.
	pods, err := suite.Admin.Kube.CoreV1().Pods("kimera-system").List(ctx, metav1.ListOptions{})
	if err != nil || len(pods.Items) != 1 {
		t.Fatalf("operator pods: %d %v", len(pods.Items), err)
	}
	logs, err := harnesskit.PodLogs(ctx, suite.Admin, "kimera-system", pods.Items[0].Name)
	if err != nil {
		t.Fatal(err)
	}
	write(t, suite.Runtime.Artifact("operator-logs.txt"), []byte(logs))
	shutdownOperator(t)
	time.Sleep(settle)
	if err := stable(ctx, 30*time.Second); err != nil {
		t.Errorf("post-mortem writes: %v", err)
	}
	capture := suite.Runtime.Artifact("audit-capture")
	boundary, err := suite.Tools.CaptureAudit(ctx, state.ClusterName+"-control-plane", capture)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(boundary)
	if err != nil {
		t.Fatal(err)
	}
	write(t, suite.Runtime.Artifact("audit-capture", "boundary.json"), encoded)
	verdict := health(t, state)

	events, err := auditcompare.DecodeEvents(bytes.NewReader(read(t, capture+"/audit.jsonl")))
	if err != nil {
		t.Fatal(err)
	}
	matrix, err := rbacgen.ParseMatrix(suite.Root + "/controller/config/rbac/permission-matrix.yaml")
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := auditcompare.ParseAdmissionInventory(suite.Root + "/controller/config/admission")
	if err != nil {
		t.Fatal(err)
	}
	ledgerPath := suite.Runtime.Artifact("negative-expectations.jsonl")
	if _, err := os.Stat(ledgerPath); errors.Is(err, fs.ErrNotExist) {
		write(t, ledgerPath, nil)
	}
	ledger, err := auditcompare.ReadLedger(ledgerPath, inventory)
	if err != nil {
		t.Fatal(err)
	}
	var discovery auditcompare.Discovery
	if err := json.Unmarshal(state.Discovery, &discovery); err != nil {
		t.Fatal(err)
	}
	report, err := auditcompare.Compare(auditcompare.Input{
		Events: events, Matrix: matrix, Ledger: ledger, Inventory: inventory, Discovery: discovery,
		HarnessUserAgents:  []string{harnesskit.ScaffoldingUserAgent, "kimera-kindharness-probe/" + harnesskit.Version},
		Health:             verdict,
		AuditFileAnomalies: boundary.Anomalies,
	})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err = json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	write(t, suite.Runtime.Artifact("audit-comparison.json"), encoded)
	if err := suite.Runtime.UpdateState(func(s *harnesskit.State) error { s.Mark(harnesskit.PhaseCaptureComplete); return nil }); err != nil {
		t.Fatal(err)
	}
	t.Logf("comparison verdict %s: %d violations, %d anomalies, %d unmatched ledger, %d integrity errors, healthy %v",
		report.Verdict, len(report.Violations), len(report.Anomalies), len(report.UnmatchedLedgerEntries), len(report.LedgerIntegrityErrors), report.AuditHealth.Healthy)
	if report.Verdict != auditcompare.VerdictPass {
		t.Errorf("audit comparison failed, see audit-comparison.json")
	}
}

func health(t *testing.T, state *harnesskit.State) auditcompare.HealthVerdict {
	t.Helper()
	ctx := t.Context()
	var baseline struct{ Apiserver harnesskit.Identity }
	if err := json.Unmarshal(state.AuditHealth, &baseline); err != nil {
		t.Fatal(err)
	}
	final, err := harnesskit.ScrapeMetrics(ctx, suite.Admin)
	if err != nil {
		t.Fatal(err)
	}
	write(t, suite.Runtime.Artifact("audit-health", "final-metrics.txt"), final)
	identity, err := harnesskit.APIServerIdentity(ctx, suite.Admin)
	if err != nil {
		t.Fatal(err)
	}
	pod, err := harnesskit.APIServerPod(ctx, suite.Admin)
	if err != nil {
		t.Fatal(err)
	}
	since, err := time.Parse(time.RFC3339, state.AuditEvidenceWindowStart)
	if err != nil {
		t.Fatal(err)
	}
	log, err := suite.Admin.Kube.CoreV1().Pods(pod.Namespace).GetLogs(pod.Name, &corev1.PodLogOptions{SinceTime: &metav1.Time{Time: since}}).DoRaw(ctx)
	if err != nil {
		t.Fatal(err)
	}
	write(t, suite.Runtime.Artifact("audit-health", "apiserver-log.txt"), log)
	return auditcompare.EvaluateHealth(auditcompare.HealthInput{
		BaselineMetrics: read(t, suite.Runtime.Artifact("audit-health", "baseline-metrics.txt")), FinalMetrics: final, APIServerLog: log,
		Before: apiserverIdentity(baseline.Apiserver), After: apiserverIdentity(identity),
	})
}

func apiserverIdentity(i harnesskit.Identity) auditcompare.APIServerIdentity {
	return auditcompare.APIServerIdentity{PodUID: i.UID, ContainerID: i.ContainerID, RestartCount: i.RestartCount}
}
