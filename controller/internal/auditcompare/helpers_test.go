package auditcompare

import (
	"context"
	"net/http"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/dynatrace-oss/kimera/controller/internal/rbacgen"
)

const (
	controllerSA = "system:serviceaccount:kimera-system:kimera-controller"
	revokerSA    = "system:serviceaccount:kimera-system:kimera-revoker"
	observerSA   = "system:serviceaccount:unguard:kimera-runner-api-observer"
	harnessUA    = "kimera-kindharness/v1"
	operatorUA   = "operator/v1"
	admissionDir = "../../config/admission"
	matrixPath   = "../../config/rbac/permission-matrix.yaml"
)

// serverNow is the fake apiserver clock; event times are offsets from it.
var serverNow = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

type fakeClock struct {
	now time.Time
	rtt time.Duration
	err error
}

func (c *fakeClock) probe(context.Context) (string, time.Duration, error) {
	return c.now.Format(http.TimeFormat), c.rtt, c.err
}

func loadInventory(t *testing.T) Inventory {
	t.Helper()
	inventory, err := ParseAdmissionInventory(admissionDir)
	if err != nil {
		t.Fatalf("inventory: %v", err)
	}
	return inventory
}

func loadMatrix(t *testing.T) *rbacgen.Matrix {
	t.Helper()
	matrix, err := rbacgen.ParseMatrix(matrixPath)
	if err != nil {
		t.Fatalf("matrix: %v", err)
	}
	return matrix
}

type ledgerFixture struct {
	t         *testing.T
	path      string
	clock     *fakeClock
	writer    *LedgerWriter
	inventory Inventory
}

func newLedger(t *testing.T) *ledgerFixture {
	t.Helper()
	f := &ledgerFixture{t: t, path: filepath.Join(t.TempDir(), "ledger.jsonl"), clock: &fakeClock{now: serverNow, rtt: 100 * time.Millisecond}, inventory: loadInventory(t)}
	f.writer = NewLedgerWriter(f.path, f.inventory, f.clock.probe)
	return f
}

func (f *ledgerFixture) append(e Expectation) {
	f.t.Helper()
	if _, err := f.writer.Append(context.Background(), e); err != nil {
		f.t.Fatalf("append %s: %v", e.ID, err)
	}
}

func (f *ledgerFixture) read() *Ledger {
	f.t.Helper()
	if f.writer == nil {
		return &Ledger{}
	}
	ledger, err := ReadLedger(f.path, f.inventory)
	if err != nil {
		f.t.Fatalf("read ledger: %v", err)
	}
	return ledger
}

func one() *int { n := 1; return &n }

var eventSeq int

// event builds a completed operator call one minute after serverNow.
func event(user, verb, group, resource, namespace, name string, code int) AuditEvent {
	eventSeq++
	at := serverNow.Add(time.Minute + time.Duration(eventSeq)*time.Millisecond)
	return AuditEvent{
		AuditID: "id-" + strconv.Itoa(eventSeq), Stage: StageResponseComplete, Verb: verb, UserAgent: operatorUA,
		User: Username{Username: user}, Code: code, StageTimestamp: at, RequestReceivedTimestamp: at,
		ObjectRef: &ObjectRef{APIGroup: group, Resource: resource, Namespace: namespace, Name: name},
	}
}

func healthy() HealthVerdict { return HealthVerdict{Healthy: true} }

func compare(t *testing.T, ledger *Ledger, events ...AuditEvent) *Report {
	t.Helper()
	report, err := Compare(Input{
		Events: events, Matrix: loadMatrix(t), Ledger: ledger, Inventory: loadInventory(t),
		Discovery:         Discovery{Groups: []DiscoveryGroup{{Name: "apps", Versions: []string{"v1"}}}},
		HarnessUserAgents: []string{harnessUA}, Health: healthy(),
	})
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	return report
}

func classes(findings []Finding) []string {
	out := []string{}
	for _, f := range findings {
		out = append(out, f.Class)
	}
	return out
}
