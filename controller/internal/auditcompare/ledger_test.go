package auditcompare

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

const proofJSON = `"clockProof":{"date":"Sun, 01 Mar 2026 12:00:00 GMT","roundTripSeconds":0.1,"hostSendTime":"2026-03-01T12:00:00Z","hostReceiveTime":"2026-03-01T12:00:00.1Z"}`

const closeProofJSON = `"clockProof":{"date":"Sun, 01 Mar 2026 12:02:00 GMT","roundTripSeconds":0.1,"hostSendTime":"2026-03-01T12:02:00Z","hostReceiveTime":"2026-03-01T12:02:00.1Z"}`

const exactLine = `{"id":"e","kind":"exact","matchType":"audit-403","identity":"i","verb":"create","apiGroup":"","resource":"pods","subresource":"","namespace":"unguard","name":"","count":1,"openedAt":"2026-03-01T11:59:58Z",` + proofJSON + "}\n"

var windowLine = strings.Replace(strings.Replace(exactLine, `"kind":"exact"`, `"kind":"window"`, 1), `"count":1,`, "", 1)

const closeLine = `{"type":"close","id":"e","closedAt":"2026-03-01T12:02:02Z",` + closeProofJSON + "}\n"

func TestProofBounds(t *testing.T) {
	lower, upper, err := ProofBounds("Sun, 01 Mar 2026 12:00:00 GMT", 1500*time.Millisecond)
	if err != nil || !lower.Equal(serverNow.Add(-3*time.Second)) || !upper.Equal(serverNow.Add(3*time.Second)) {
		t.Errorf("bounds = %v %v %v", lower, upper, err)
	}
	for label, probe := range map[string]struct {
		date string
		rtt  time.Duration
	}{"slow": {"Sun, 01 Mar 2026 12:00:00 GMT", 2001 * time.Millisecond}, "missing": {"", 0}, "unparsable": {"yesterday", 0}, "negative": {"Sun, 01 Mar 2026 12:00:00 GMT", -time.Second}} {
		if _, _, err := ProofBounds(probe.date, probe.rtt); err == nil {
			t.Errorf("%s: accepted", label)
		}
	}
}

func TestLedgerIntegrityRead(t *testing.T) {
	edit := func(line, old, updated string) string {
		if !strings.Contains(line, old) {
			t.Fatalf("fixture lacks %s", old)
		}
		return strings.Replace(line, old, updated, 1)
	}
	valid := map[string]string{"empty": "", "exact": exactLine, "closed window": windowLine + closeLine}
	for label, text := range valid {
		ledger, err := ParseLedger(strings.NewReader(text), Inventory{})
		if err != nil || len(ledger.IntegrityErrors) != 0 {
			t.Errorf("%s: %v %v", label, err, ledger.IntegrityErrors)
		}
	}
	second := edit(windowLine, `"id":"e"`, `"id":"f"`)
	invalid := map[string]string{
		"not json":            "nope\n",
		"blank line":          "\n" + exactLine,
		"partial line":        strings.TrimSuffix(exactLine, "\n"),
		"trailing data":       strings.TrimSuffix(exactLine, "\n") + " {}\n",
		"unknown field":       edit(exactLine, `"count":1`, `"count":1,"extra":1`),
		"duplicate key":       edit(exactLine, `"count":1`, `"count":1,"count":1`),
		"null field":          edit(exactLine, `"name":""`, `"name":null`),
		"missing field":       edit(exactLine, `"subresource":"",`, ""),
		"missing proof":       edit(exactLine, ","+proofJSON, ""),
		"missing count":       edit(exactLine, `"count":1,`, ""),
		"zero count":          edit(exactLine, `"count":1`, `"count":0`),
		"count on window":     edit(windowLine, `"name":""`, `"name":"","count":1`) + closeLine,
		"cause forbidden":     edit(exactLine, `"count":1`, `"count":1,"cause":"c"`),
		"cause required":      edit(exactLine, `"audit-403"`, `"vap-denial"`),
		"bad kind":            edit(exactLine, `"exact"`, `"range"`),
		"bad matchType":       edit(exactLine, `"audit-403"`, `"audit-401"`),
		"empty id":            edit(exactLine, `"id":"e"`, `"id":""`),
		"duplicate id":        exactLine + exactLine,
		"slow probe":          edit(exactLine, `"roundTripSeconds":0.1`, `"roundTripSeconds":2.5`),
		"bad date":            edit(exactLine, "Sun, 01 Mar 2026 12:00:00 GMT", "later"),
		"openedAt not bound":  edit(exactLine, "11:59:58Z", "11:00:00Z"),
		"hard denial":         edit(edit(exactLine, `"verb":"create"`, `"verb":"list"`), `"resource":"pods"`, `"resource":"secrets"`),
		"unclosed window":     windowLine,
		"close without open":  closeLine,
		"close of exact":      exactLine + closeLine,
		"double close":        windowLine + closeLine + closeLine,
		"close before open":   windowLine + edit(edit(closeLine, "12:02:02Z", "11:00:02Z"), "12:02:00 GMT", "11:00:00 GMT"),
		"close unknown field": windowLine + edit(closeLine, `"type":"close"`, `"type":"close","x":1`),
		"clock error":         windowLine + `{"type":"close","id":"e","closedAt":"","clockError":"boom"}` + "\n",
		"overlap":             windowLine + second + closeLine + edit(closeLine, `"id":"e"`, `"id":"f"`),
	}
	for label, text := range invalid {
		ledger, err := ParseLedger(strings.NewReader(text), Inventory{})
		if err != nil {
			t.Errorf("%s: %v", label, err)
			continue
		}
		if len(ledger.IntegrityErrors) == 0 {
			t.Errorf("%s: no integrity error", label)
		}
		r := compare(t, ledger)
		wantVerdict(t, label, r, VerdictFail)
	}
	// Sequential windows do not overlap.
	text := windowLine + closeLine + second + edit(closeLine, `"id":"e"`, `"id":"f"`)
	if ledger, err := ParseLedger(strings.NewReader(text), Inventory{}); err != nil || len(ledger.IntegrityErrors) != 0 {
		t.Errorf("sequential: %v %v", err, ledger.IntegrityErrors)
	}
	if _, err := ReadLedger(t.TempDir()+"/absent", Inventory{}); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("absent ledger: %v", err)
	}
}

func TestLedgerWriter(t *testing.T) {
	ctx := context.Background()
	f := newLedger(t)
	window := Expectation{ID: "w", Kind: KindWindow, MatchType: MatchAudit403, Identity: observerSA, Verb: "create", Resource: "pods", Namespace: "unguard"}
	entry, err := f.writer.Append(ctx, window)
	if err != nil || !entry.OpenedAt.Equal(serverNow.Add(-2*time.Second)) {
		t.Fatalf("append: %v openedAt %v", err, entry.OpenedAt)
	}
	before, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	overlap := window
	overlap.ID = "w2"
	hard := Expectation{ID: "h", Kind: KindExact, MatchType: MatchAudit403, Identity: controllerSA, Verb: "create", APIGroup: "rbac.authorization.k8s.io", Resource: "roles", Count: one()}
	duplicate := window
	duplicate.MatchType = MatchSSARDenial
	noCount := Expectation{ID: "n", Kind: KindExact, MatchType: MatchAudit403, Identity: observerSA, Verb: "create", Resource: "pods"}
	for label, e := range map[string]Expectation{"overlap": overlap, "hard denial": hard, "duplicate id": duplicate, "no count": noCount} {
		if _, err := f.writer.Append(ctx, e); err == nil {
			t.Errorf("%s: accepted", label)
		}
	}
	other := window
	other.ID, other.MatchType = "other", MatchSSARDenial
	f.append(other)
	if err := f.writer.Close(ctx, "missing"); err == nil {
		t.Error("close without open accepted")
	}
	if err := f.writer.Close(ctx, "w"); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := f.writer.Close(ctx, "w"); err == nil {
		t.Error("double close accepted")
	}
	f.clock.err = errors.New("readyz down")
	if _, err := f.writer.Append(ctx, overlap); err == nil {
		t.Error("append without probe accepted")
	}
	if err := f.writer.Close(ctx, "other"); err == nil {
		t.Error("failed close probe not reported")
	}
	after, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(after), string(before)) || strings.Count(string(after), "\n") != 4 || !strings.Contains(string(after), `"closedAt":"","clockError":"readyz down"`) {
		t.Errorf("ledger not append-only or wrong:\n%s", after)
	}
	ledger := f.read()
	if len(ledger.IntegrityErrors) != 1 || !strings.Contains(ledger.IntegrityErrors[0], "readyz down") {
		t.Errorf("integrity = %v", ledger.IntegrityErrors)
	}
	// A slow close probe is also recorded as a clockError close.
	slow := newLedger(t)
	slow.append(window)
	slow.clock.rtt = 3 * time.Second
	if err := slow.writer.Close(ctx, "w"); err == nil {
		t.Error("slow close probe accepted")
	}
	if data, err := os.ReadFile(slow.path); err != nil || !strings.Contains(string(data), "clockError") {
		t.Errorf("slow close: %v %s", err, data)
	}
}
