package auditcompare

import (
	"strings"
	"testing"
)

const baselineMetrics = `# HELP apiserver_audit_event_total [ALPHA] Counter.
# TYPE apiserver_audit_event_total counter
apiserver_audit_event_total 10
other_total{a="x y}",b="\"q"} 1 1700000000000
`

const finalMetrics = `apiserver_audit_event_total 25
apiserver_audit_error_total{plugin="webhook"} 4
apiserver_audit_error_total{plugin="log"} 0
`

func TestAuditBackendHealthGateControl(t *testing.T) {
	identity := APIServerIdentity{PodUID: "u", ContainerID: "containerd://c", RestartCount: 0}
	good := HealthInput{BaselineMetrics: []byte(baselineMetrics), FinalMetrics: []byte(finalMetrics), APIServerLog: []byte("I0301 started\n"), Before: identity, After: identity}
	if v := EvaluateHealth(good); !v.Healthy || len(v.Failures) != 0 || v.Baseline.Events != 10 || v.Final.Events != 25 {
		t.Fatalf("good = %+v", v)
	}
	mutations := map[string]func(*HealthInput){
		"error delta": func(h *HealthInput) {
			h.FinalMetrics = []byte(finalMetrics + `apiserver_audit_error_total{plugin="log",x="y"} 1` + "\n")
		},
		"baseline errors": func(h *HealthInput) {
			h.BaselineMetrics = []byte(baselineMetrics + `apiserver_audit_error_total{plugin="log"} 1` + "\n")
		},
		"log line":           func(h *HealthInput) { h.APIServerLog = []byte("E0301 Error in audit plugin 'log'\n") },
		"missing log":        func(h *HealthInput) { h.APIServerLog = nil },
		"missing baseline":   func(h *HealthInput) { h.BaselineMetrics = nil },
		"missing final":      func(h *HealthInput) { h.FinalMetrics = nil },
		"unparsable":         func(h *HealthInput) { h.FinalMetrics = []byte("<html>forbidden</html>") },
		"liveness absent":    func(h *HealthInput) { h.BaselineMetrics = []byte("x_total 1\n") },
		"liveness flat":      func(h *HealthInput) { h.FinalMetrics = []byte("apiserver_audit_event_total 10\n") },
		"liveness NaN":       func(h *HealthInput) { h.FinalMetrics = []byte("apiserver_audit_event_total NaN\n") },
		"pod replaced":       func(h *HealthInput) { h.After.PodUID = "v" },
		"container replaced": func(h *HealthInput) { h.After.ContainerID = "d" },
		"restarted":          func(h *HealthInput) { h.After.RestartCount = 1 },
		"no containerID":     func(h *HealthInput) { h.Before.ContainerID, h.After.ContainerID = "", "" },
	}
	for label, mutate := range mutations {
		input := good
		mutate(&input)
		v := EvaluateHealth(input)
		if v.Healthy || len(v.Failures) == 0 {
			t.Errorf("%s: healthy %+v", label, v)
		}
		r, err := Compare(Input{Matrix: loadMatrix(t), Ledger: &Ledger{}, Health: v})
		if err != nil {
			t.Fatal(err)
		}
		wantVerdict(t, label, r, VerdictFail)
		if !strings.Contains(strings.Join(r.AuditHealth.Failures, ";"), strings.Join(v.Failures, ";")) {
			t.Errorf("%s: report health = %+v", label, r.AuditHealth)
		}
	}
	if _, err := ParseAuditMetrics([]byte("# only comments\n")); err == nil {
		t.Error("empty scrape accepted")
	}
}
