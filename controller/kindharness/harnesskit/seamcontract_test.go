package harnesskit

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func TestHarnessV2SeamContractControl(t *testing.T) {
	contracts := []struct {
		name string
		run  func(*testing.T)
	}{
		{"termination-message-reader", testTerminationMessageReaderSeamContract},
		{"incident-writer-fixture-states", testIncidentWriterFixtureSeamContract},
		{"product-release-preload-input", testProductReleasePreloadInputSeamContract},
		{"activation-installation-inventory", testActivationInstallationSeamContract},
		{"trust-projection-files-and-pins", testTrustProjectionSeamContract},
	}
	for _, contract := range contracts {
		t.Run(contract.name, contract.run)
	}
}

func testTerminationMessageReaderSeamContract(t *testing.T) {
	finished := metav1.NewTime(time.Unix(1700000001, 0).UTC())
	pod := syntheticTerminatedProbePod(corev1.PodSucceeded, "contract-result", finished)
	evidence, err := ReadProbeTerminationMessage(pod, "probe")
	if err != nil {
		t.Fatalf("terminated pod status rejected: %v", err)
	}
	if evidence.Message != "contract-result" || evidence.Source != TerminationMessageCurrent {
		t.Fatalf("unexpected evidence: %+v", evidence)
	}
	if evidence.Namespace != "synthetic" || evidence.Name != "probe-pod" || evidence.UID != "synthetic-pod-uid" {
		t.Fatalf("pod identity not preserved: %+v", evidence)
	}

	lastOnly := syntheticTerminatedProbePod(corev1.PodFailed, "", finished)
	lastOnly.Status.ContainerStatuses[0].State.Terminated = nil
	lastOnly.Status.ContainerStatuses[0].LastTerminationState.Terminated = &corev1.ContainerStateTerminated{
		Message: "retry-result", FinishedAt: finished,
	}
	if _, err := ReadProbeTerminationMessage(lastOnly, "probe"); err == nil {
		t.Error("last-only termination state accepted")
	}

	consistentLast := pod.DeepCopy()
	consistentLast.Status.ContainerStatuses[0].LastTerminationState.Terminated = &corev1.ContainerStateTerminated{
		Message: "contract-result", FinishedAt: finished,
	}
	evidence, err = ReadProbeTerminationMessage(consistentLast, "probe")
	if err != nil {
		t.Fatalf("consistent stale last termination rejected: %v", err)
	}
	if evidence.Message != "contract-result" || evidence.Source != TerminationMessageCurrent {
		t.Fatalf("current termination did not win consistent stale-last input: %+v", evidence)
	}

	running := syntheticTerminatedProbePod(corev1.PodRunning, "early-result", finished)
	runningWithStaleLast := syntheticTerminatedProbePod(corev1.PodFailed, "", finished)
	runningWithStaleLast.Status.ContainerStatuses[0].State = corev1.ContainerState{
		Running: &corev1.ContainerStateRunning{},
	}
	runningWithStaleLast.Status.ContainerStatuses[0].LastTerminationState.Terminated = &corev1.ContainerStateTerminated{
		Message: "contract-result", FinishedAt: finished,
	}
	runningAndTerminated := syntheticTerminatedProbePod(corev1.PodSucceeded, "contract-result", finished)
	runningAndTerminated.Status.ContainerStatuses[0].State.Running = &corev1.ContainerStateRunning{}
	waiting := syntheticTerminatedProbePod(corev1.PodFailed, "", finished)
	waiting.Status.ContainerStatuses[0].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{}}
	lastRunning := pod.DeepCopy()
	lastRunning.Status.ContainerStatuses[0].LastTerminationState = corev1.ContainerState{
		Running: &corev1.ContainerStateRunning{},
	}
	cases := map[string]*corev1.Pod{
		"nil":                             nil,
		"not terminal":                    running,
		"missing identity":                func() *corev1.Pod { copy := pod.DeepCopy(); copy.UID = ""; return copy }(),
		"missing message":                 syntheticTerminatedProbePod(corev1.PodSucceeded, "", finished),
		"unfinished state":                syntheticTerminatedProbePod(corev1.PodSucceeded, "contract-result", metav1.Time{}),
		"current running with stale last": runningWithStaleLast,
		"current running and terminated":  runningAndTerminated,
		"current waiting":                 waiting,
		"last state running":              lastRunning,
	}
	for name, fixture := range cases {
		if _, err := ReadProbeTerminationMessage(fixture, "probe"); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := ReadProbeTerminationMessage(pod, "absent"); err == nil {
		t.Error("missing container accepted")
	}
	ambiguous := pod.DeepCopy()
	ambiguous.Status.ContainerStatuses[0].LastTerminationState.Terminated = &corev1.ContainerStateTerminated{
		Message: "different-result", FinishedAt: finished,
	}
	if _, err := ReadProbeTerminationMessage(ambiguous, "probe"); err == nil {
		t.Error("contradictory current and last termination messages accepted")
	}

	source, err := os.ReadFile("terminationmessage.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"GetLogs", "PodLogOptions", "PodLogs(", "pods/log"} {
		if strings.Contains(string(source), forbidden) {
			t.Errorf("termination reader source contains forbidden log evidence path %q", forbidden)
		}
	}
}

func syntheticTerminatedProbePod(phase corev1.PodPhase, message string, finished metav1.Time) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "synthetic", Name: "probe-pod", UID: types.UID("synthetic-pod-uid")},
		Status: corev1.PodStatus{
			Phase: phase,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "probe",
				State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
					Message: message, FinishedAt: finished,
				}},
			}},
		},
	}
}

func incidentFixtureHasPointerMethod(t *testing.T, source []byte) bool {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "incidentfixture.go", source, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv == nil || len(fn.Recv.List) != 1 {
			continue
		}
		star, ok := fn.Recv.List[0].Type.(*ast.StarExpr)
		if !ok {
			continue
		}
		if ident, ok := star.X.(*ast.Ident); ok && ident.Name == "IncidentWriterFixture" {
			return true
		}
	}
	return false
}

func testIncidentWriterFixtureSeamContract(t *testing.T) {
	fixture, err := NewIncidentWriterFixture(IncidentWriterInvalidationPending, 10, 4)
	if err != nil {
		t.Fatalf("pending fixture rejected: %v", err)
	}
	if string(IncidentWriterInvalidationPending) != "InvalidationPending" || string(IncidentWriterInvalidated) != "Invalidated" {
		t.Fatalf("fixture state values drifted: %q %q", IncidentWriterInvalidationPending, IncidentWriterInvalidated)
	}
	advanced, err := fixture.AdvanceSourcePosition(12)
	if err != nil {
		t.Fatalf("source advancement rejected: %v", err)
	}
	if advanced.SourcePosition() != 12 || advanced.RetryCheckpoint() != 4 || advanced.State() != IncidentWriterInvalidationPending {
		t.Fatalf("advancement did not preserve fixture inputs: %+v", advanced)
	}
	invalidated, err := advanced.Invalidate()
	if err != nil {
		t.Fatalf("invalidation rejected: %v", err)
	}
	if invalidated.State() != IncidentWriterInvalidated || invalidated.SourcePosition() != 12 || invalidated.RetryCheckpoint() != 4 {
		t.Fatalf("invalidation did not preserve positions: %+v", invalidated)
	}
	if reflect.TypeOf(fixture).NumField() == 0 {
		t.Fatal("fixture carries no controlled state")
	}
	for i := 0; i < reflect.TypeOf(fixture).NumField(); i++ {
		if reflect.TypeOf(fixture).Field(i).IsExported() {
			t.Fatalf("fixture exposes mutable field %s", reflect.TypeOf(fixture).Field(i).Name)
		}
	}
	source, err := os.ReadFile("incidentfixture.go")
	if err != nil {
		t.Fatal(err)
	}
	if incidentFixtureHasPointerMethod(t, source) {
		t.Fatal("fixture exposes pointer-receiver mutation methods")
	}
	if count := strings.Count(string(source), "IncidentWriterFixtureState ="); count != 2 {
		t.Fatalf("fixture exposes %d states, want exactly 2", count)
	}
	if _, err := invalidated.Invalidate(); err == nil {
		t.Error("duplicate invalidation accepted")
	}
	for name, position := range map[string]uint64{"same": 12, "regressed": 11} {
		if _, err := invalidated.AdvanceSourcePosition(position); err == nil {
			t.Errorf("%s source position accepted", name)
		}
	}
	if _, err := NewIncidentWriterFixture(IncidentWriterFixtureState("Created"), 10, 4); err == nil {
		t.Error("unknown fixture state accepted")
	}
	if _, err := NewIncidentWriterFixture(IncidentWriterInvalidationPending, 3, 4); err == nil {
		t.Error("retry checkpoint after the source position accepted")
	}
}

func testProductReleasePreloadInputSeamContract(t *testing.T) {
	input := syntheticProductReleasePreloadInput()
	if err := ValidateProductReleasePreloadShape(input); err != nil {
		t.Errorf("documented probelock receive input shape rejected: %v", err)
	} else if err := ValidateProductReleasePreloadInput(input); !errors.Is(err, ErrProductReleaseInputAbsent) {
		t.Errorf("synthetic input did not fail closed as absent product input: %v", err)
	}

	fixtureRef := "docker.io/library/kimera-kind-probe@sha256:" + strings.Repeat("f", 64)
	setReleaseDigestRef := func(input *ProductReleasePreloadInput, ref string) {
		input.ReleaseArtifact.DigestRef = ref
		input.Import.Command[1] = ref
	}
	malformedRef := func(name string) string {
		return name + "@sha256:" + strings.Repeat("a", 64)
	}
	cases := map[string]func(*ProductReleasePreloadInput){
		"fixture image": func(input *ProductReleasePreloadInput) {
			setReleaseDigestRef(input, fixtureRef)
		},
		"missing release input": func(input *ProductReleasePreloadInput) {
			input.ReleaseArtifact = ProductReleaseArtifactInput{}
		},
		"missing probelock receive input": func(input *ProductReleasePreloadInput) {
			input.ProbeLockReceive = ProductReleaseProbeLockReceiveInput{}
		},
		"missing probelock release flag": func(input *ProductReleasePreloadInput) {
			input.ProbeLockReceive.Command = []string{
				"probelock", "receive", "--omit", "omitted", "--pins",
				input.ProbeLockReceive.Command[5],
				input.ProbeLockReceive.Command[6],
				input.ProbeLockReceive.Command[7],
			}
		},
		"missing probelock pins flag": func(input *ProductReleasePreloadInput) {
			input.ProbeLockReceive.Command = []string{
				"probelock", "receive", "--release", "probe-release.json", "--omit",
				input.ProbeLockReceive.Command[5],
				input.ProbeLockReceive.Command[6],
				input.ProbeLockReceive.Command[7],
			}
		},
		"missing probelock pin material": func(input *ProductReleasePreloadInput) {
			input.ProbeLockReceive.Command = input.ProbeLockReceive.Command[:7]
		},
		"extra probelock pin material": func(input *ProductReleasePreloadInput) {
			input.ProbeLockReceive.Command = append(input.ProbeLockReceive.Command, "extra")
		},
		"positional digest surrogate": func(input *ProductReleasePreloadInput) {
			input.ProbeLockReceive.Command = []string{"probelock", "receive", input.ReleaseArtifact.DigestRef}
		},
		"missing measured import contract": func(input *ProductReleasePreloadInput) {
			input.Import = ProductReleaseImportContract{}
		},
		"non-import command": func(input *ProductReleasePreloadInput) {
			input.Import.Command = []string{"sh", "-c", "./import.sh"}
		},
		"incomplete node measurement": func(input *ProductReleasePreloadInput) {
			input.Import.NodeRecords = input.Import.NodeRecords[:1]
		},
		"fixture node digest": func(input *ProductReleasePreloadInput) {
			input.Import.NodeRecords[0].DigestRefs[0] = fixtureRef
		},
		"malformed repository": func(input *ProductReleasePreloadInput) {
			setReleaseDigestRef(input, malformedRef("%"))
		},
		"double-slash repository": func(input *ProductReleasePreloadInput) {
			setReleaseDigestRef(input, malformedRef("releases.example.test//kimera/probe"))
		},
		"empty repository component": func(input *ProductReleasePreloadInput) {
			setReleaseDigestRef(input, malformedRef("releases.example.test/kimera/probe/"))
		},
		"embedded at-sign repository": func(input *ProductReleasePreloadInput) {
			setReleaseDigestRef(input, malformedRef("releases.example.test/kimera/probe@x"))
		},
		"malformed domain": func(input *ProductReleasePreloadInput) {
			setReleaseDigestRef(input, malformedRef("releases.example.test:abc/kimera/probe"))
		},
		"malformed tag": func(input *ProductReleasePreloadInput) {
			setReleaseDigestRef(input, malformedRef("releases.example.test/kimera/probe:-bad"))
		},
	}
	for name, mutate := range cases {
		fixture := syntheticProductReleasePreloadInput()
		mutate(&fixture)
		if err := ValidateProductReleasePreloadShape(fixture); err == nil {
			t.Errorf("%s passed shape validation", name)
		}
		if err := ValidateProductReleasePreloadInput(fixture); err == nil || errors.Is(err, ErrProductReleaseInputAbsent) {
			t.Errorf("%s was not rejected before the product-input absence gate", name)
		}
	}

	source, err := os.ReadFile("releasepreload.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"exec.Command", "kind load", "docker ", "os.WriteFile", "os.Remove"} {
		if strings.Contains(string(source), forbidden) {
			t.Errorf("release preload validation source contains mutation path %q", forbidden)
		}
	}
}

func syntheticProductReleasePreloadInput() ProductReleasePreloadInput {
	releaseDigest := strings.Repeat("a", 64)
	receivedDigest := strings.Repeat("b", 64)
	nodeImageDigest := strings.Repeat("c", 64)
	importedDigest := strings.Repeat("d", 64)
	keyFingerprint := strings.Repeat("e", 64)
	lockSHA256 := strings.Repeat("9", 64)
	return ProductReleasePreloadInput{
		ReleaseArtifact: ProductReleaseArtifactInput{DigestRef: "releases.example.test/kimera/probe@sha256:" + releaseDigest},
		ProbeLockReceive: ProductReleaseProbeLockReceiveInput{
			Command: []string{
				"probelock", "receive", "--release", "probe-release.json", "--pins",
				keyFingerprint, "17", lockSHA256,
			},
			DigestRefs: []string{"artifacts.example.test/kimera/probe/received@sha256:" + receivedDigest},
		},
		Import: ProductReleaseImportContract{
			Platform:           "linux/amd64",
			NodeImageDigestRef: "kindest/node:v1.30.0@sha256:" + nodeImageDigest,
			ContainerdVersion:  "2.3.4",
			Command:            []string{"/opt/probe/import.sh", "releases.example.test/kimera/probe@sha256:" + releaseDigest},
			ExpectedNodes:      []string{"kind-control-plane", "kind-worker"},
			NodeRecords: []ProductReleaseNodeImportRecord{
				{Node: "kind-control-plane", DigestRefs: []string{"releases.example.test/kimera/probe@sha256:" + importedDigest}},
				{Node: "kind-worker", DigestRefs: []string{"releases.example.test/kimera/probe@sha256:" + importedDigest}},
			},
		},
	}
}
