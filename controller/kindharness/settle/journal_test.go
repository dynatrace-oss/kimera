package settle

import (
	"encoding/json"
	"strings"
	"testing"
)

const t0 = int64(1)<<60 + 1000 // above the float64 exact-integer boundary

func decls() Declarations {
	return Declarations{
		"w-a": {Shape: "W01", Instance: "cluster"},
		"w-b": {Shape: "W02", Instance: "cluster"},
		"wf":  {Shape: "WF01", Instance: "kimera-system"},
		"c":   {Shape: "C01", Instance: "all"},
	}
}

func line(kind, worker string, seq int, mono int64, extra map[string]any) string {
	d := decls()[worker]
	m := map[string]any{"schemaVersion": SchemaVersion, "recordType": kind, "trialId": "tr", "journalSeq": seq, "workerId": worker,
		"shapeId": d.Shape, "measurementInstance": d.Instance, "monoNanos": mono, "wallUTC": "2026-01-02T03:04:05.000000001Z"}
	for k, v := range extra {
		m[k] = v
	}
	raw, _ := json.Marshal(m)
	return string(raw) + "\n"
}

func start(worker string, seq int, mono int64, id string) string {
	return line("opStart", worker, seq, mono, map[string]any{"operationId": id})
}

func result(worker string, seq int, mono int64, id string) string {
	return line("opResult", worker, seq, mono, map[string]any{"operationId": id, "outcomeClass": "success", "httpStatus": 201, "errorClass": ""})
}

func wstart(seq int, mono int64, id string) string {
	return line("watchStart", "wf", seq, mono, map[string]any{"watchAttemptId": id})
}

func wopen(seq int, mono int64, id string) string {
	return line("watchOpen", "wf", seq, mono, map[string]any{"watchAttemptId": id, "httpStatus": 200})
}

func werr(seq int, mono int64, id, class string, status int) string {
	return line("watchError", "wf", seq, mono, map[string]any{"watchAttemptId": id, "httpStatus": status, "errorClass": class})
}

func wclose(worker string, seq int, mono int64, id string) string {
	return line("watchClose", worker, seq, mono, map[string]any{"watchAttemptId": id, "httpStatus": 200, "closeClass": "local-close"})
}

func parse(t *testing.T, lines ...string) Journal {
	t.Helper()
	j, err := ParseJournal([]byte(strings.Join(lines, "")), "tr", decls())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return j
}

func TestSettleJournalControl(t *testing.T) {
	t.Run("brackets and exact t0 ordering", func(t *testing.T) {
		// journalSeq order differs from timestamp order across workers.
		j := parse(t,
			start("w-a", 1, t0-10, "before"), result("w-a", 2, t0-1, "before"),
			start("w-a", 3, t0-1, "after"), result("w-a", 4, t0+1, "after"),
			start("w-b", 5, t0-5, "equal-result"), result("w-b", 6, t0, "equal-result"),
			start("w-b", 7, t0, "equal-start"),
			start("w-b", 8, t0-7, "unclosed"),
		)
		want := map[string]bool{"before": false, "after": true, "equal-result": false, "equal-start": false, "unclosed": true}
		for _, op := range j.Ops {
			if got := op.OpenAt(t0); got != want[op.Start.OperationID] {
				t.Errorf("%s open=%v", op.Start.OperationID, got)
			}
			if op.Start.OperationID == "equal-result" && op.SucceededBefore(t0) {
				t.Error("equality must not prove success")
			}
			if op.Start.OperationID == "unclosed" && (op.Result != nil || op.SucceededBefore(t0)) {
				t.Error("unclosed bracket counted as success")
			}
		}
		if j.Incomplete() != 2 {
			t.Errorf("incomplete=%d", j.Incomplete())
		}
	})

	q := map[string]Query{"a1": {Canonical: map[string][]string{"sendInitialEvents": {"true"}, "resourceVersionMatch": {"NotOlderThan"}}}, "a2": {}}
	watches := []struct {
		name  string
		minor string
		lines []string
		valid bool
	}{
		{"open at t0", "1.35", []string{wstart(1, t0-9, "a1"), wopen(2, t0-8, "a1")}, true},
		{"open equals t0", "1.35", []string{wstart(1, t0-9, "a1"), wopen(2, t0, "a1")}, false},
		{"v1.30 watch-list fallback", "1.30", []string{wstart(1, t0-9, "a1"), werr(2, t0-8, "a1", "status", 422), wstart(3, t0-7, "a2"), wopen(4, t0-6, "a2")}, true},
		{"fallback on v1.35", "1.35", []string{wstart(1, t0-9, "a1"), werr(2, t0-8, "a1", "status", 422), wstart(3, t0-7, "a2"), wopen(4, t0-6, "a2")}, false},
		{"other status", "1.30", []string{wstart(1, t0-9, "a1"), werr(2, t0-8, "a1", "status", 403), wstart(3, t0-7, "a2"), wopen(4, t0-6, "a2")}, false},
		{"other class", "1.30", []string{wstart(1, t0-9, "a1"), werr(2, t0-8, "a1", "roundtrip", 0), wstart(3, t0-7, "a2"), wopen(4, t0-6, "a2")}, false},
		{"later attempt error", "1.30", []string{wstart(1, t0-9, "a2"), werr(2, t0-8, "a2", "status", 422), wstart(3, t0-7, "a1"), werr(4, t0-6, "a1", "status", 422), wstart(5, t0-5, "a3"), wopen(6, t0-4, "a3")}, false},
		{"tied first attempts", "1.30", []string{wstart(1, t0-9, "a1"), werr(2, t0-8, "a1", "status", 422), wstart(3, t0-9, "a2"), wopen(4, t0-6, "a2")}, false},
		{"close after open before t0", "1.35", []string{wstart(1, t0-9, "a1"), wopen(2, t0-8, "a1"), wclose("wf", 3, t0-7, "a1"), wstart(4, t0-6, "a2"), wopen(5, t0-5, "a2")}, false},
		{"close at t0", "1.35", []string{wstart(1, t0-9, "a1"), wopen(2, t0-8, "a1"), wclose("wf", 3, t0, "a1")}, false},
		{"close after t0", "1.35", []string{wstart(1, t0-9, "a1"), wopen(2, t0-8, "a1"), wclose("wf", 3, t0+1, "a1")}, true},
	}
	for _, c := range watches {
		t.Run(c.name, func(t *testing.T) {
			j := parse(t, c.lines...)
			err := j.WatchValid("wf", c.minor, t0, q)
			if (err == nil) != c.valid {
				t.Fatalf("valid=%v err=%v", c.valid, err)
			}
		})
	}

	t.Run("control canary close earns no coverage", func(t *testing.T) {
		j := parse(t,
			line("watchStart", "c", 1, t0-9, map[string]any{"watchAttemptId": "x"}),
			line("watchOpen", "c", 2, t0-8, map[string]any{"watchAttemptId": "x", "httpStatus": 200}),
			wclose("c", 3, t0-7, "x"))
		if err := j.WatchValid("wf", "1.35", t0, q); err == nil {
			t.Fatal("control watch counted as WF coverage")
		}
	})

	good := start("w-a", 1, t0-9, "o")
	replace := func(s, old, new string) string { return strings.Replace(s, old, new, 1) }
	corrupt := map[string][]string{
		"decimal integer":        {replace(good, `"journalSeq":1`, `"journalSeq":1.0`)},
		"exponent integer":       {replace(good, `"journalSeq":1`, `"journalSeq":1e0`)},
		"missing field":          {replace(good, `"trialId":"tr",`, ``)},
		"unknown field":          {replace(good, `"trialId":"tr",`, `"trialId":"tr","x":1,`)},
		"duplicate key":          {replace(good, `"trialId":"tr",`, `"trialId":"tr","trialId":"tr",`)},
		"other schema":           {replace(good, SchemaVersion, "kimera-settle-journal/v2")},
		"undeclared shape":       {replace(good, `"W01"`, `"W09"`)},
		"undeclared instance":    {replace(good, `"cluster"`, `"other"`)},
		"worker shape mismatch":  {replace(good, `"w-a"`, `"w-b"`)},
		"non-positive clock":     {start("w-a", 1, 0, "o")},
		"sequence gap":           {good, start("w-a", 3, t0, "p")},
		"duplicate start":        {good, start("w-a", 2, t0, "o")},
		"result without start":   {result("w-a", 1, t0, "o")},
		"duplicate result":       {good, result("w-a", 2, t0, "o"), result("w-a", 3, t0, "o")},
		"repeated field":         {good, result("w-b", 2, t0, "o")},
		"backward result":        {good, result("w-a", 2, t0-10, "o")},
		"duplicate watch start":  {wstart(1, t0, "a"), wstart(2, t0, "a")},
		"open without start":     {wopen(1, t0, "a")},
		"duplicate open":         {wstart(1, t0, "a"), wopen(2, t0, "a"), wopen(3, t0, "a")},
		"close without open":     {wstart(1, t0, "a"), wclose("wf", 2, t0, "a")},
		"duplicate terminal":     {wstart(1, t0, "a"), werr(2, t0, "a", "read", 200), werr(3, t0, "a", "read", 200)},
		"record after terminal":  {wstart(1, t0, "a"), werr(2, t0, "a", "read", 0), wopen(3, t0, "a")},
		"backward open":          {wstart(1, t0, "a"), wopen(2, t0-1, "a")},
		"backward terminal":      {wstart(1, t0, "a"), wopen(2, t0+2, "a"), wclose("wf", 3, t0+1, "a")},
		"terminal before start":  {wstart(1, t0, "a"), werr(2, t0-1, "a", "read", 0)},
		"malformed json":         {"{\n"},
		"partial final line":     {good, `{"schemaVersion"`},
		"oversize record":        {start("w-a", 1, t0, strings.Repeat("o", MaxRecordBytes))},
		"raw error class":        {good, line("opResult", "w-a", 2, t0, map[string]any{"operationId": "o", "outcomeClass": "client-error", "httpStatus": 0, "errorClass": "dial tcp refused"})},
		"success without status": {good, line("opResult", "w-a", 2, t0, map[string]any{"operationId": "o", "outcomeClass": "success", "httpStatus": 500, "errorClass": ""})},
	}
	for name, lines := range corrupt {
		t.Run("corrupt "+name, func(t *testing.T) {
			if _, err := ParseJournal([]byte(strings.Join(lines, "")), "tr", decls()); err == nil {
				t.Fatal("accepted")
			}
		})
	}

	t.Run("missing keyed query record", func(t *testing.T) {
		j := parse(t, wstart(1, t0-9, "a9"), wopen(2, t0-8, "a9"))
		if err := j.CheckQueries(q, decls()); err == nil {
			t.Fatal("accepted")
		}
	})

	t.Run("list operation query record", func(t *testing.T) {
		listing := Declarations{"w-a": {Shape: "W01", Instance: "cluster", Verb: "list"}}
		cases := map[string]struct {
			lines   []string
			wantErr bool
		}{
			"resolved without record": {[]string{start("w-a", 1, t0-9, "o"), result("w-a", 2, t0-8, "o")}, true},
			"killed in flight":        {[]string{start("w-a", 1, t0-9, "o")}, false},
		}
		for name, c := range cases {
			j := parse(t, c.lines...)
			if err := j.CheckQueries(map[string]Query{}, listing); (err != nil) != c.wantErr {
				t.Fatalf("%s: err=%v wantErr=%v", name, err, c.wantErr)
			}
		}
	})

	t.Run("writer rejects short, failed and oversize writes", func(t *testing.T) {
		for name, write := range map[string]func([]byte) (int, error){
			"short": func(b []byte) (int, error) { return len(b) - 1, nil },
			"error": func([]byte) (int, error) { return 0, errTest },
		} {
			w := NewJournalWriter("tr", write, func() (int64, error) { return t0, nil })
			if err := w.Emit(Record{RecordType: "opStart", WorkerID: "w-a", ShapeID: "W01", MeasurementInstance: "cluster", OperationID: "o"}); err == nil {
				t.Errorf("%s accepted", name)
			}
		}
		calls := 0
		w := NewJournalWriter("tr", func(b []byte) (int, error) { calls++; return len(b), nil }, func() (int64, error) { return t0, nil })
		if err := w.Emit(Record{RecordType: "opStart", OperationID: strings.Repeat("o", MaxRecordBytes)}); err == nil || calls != 0 {
			t.Errorf("oversize written: %v %d", err, calls)
		}
	})

	t.Run("writer output parses", func(t *testing.T) {
		var out []byte
		w := NewJournalWriter("tr", func(b []byte) (int, error) { out = append(out, b...); return len(b), nil }, MonoNanos)
		base := Record{WorkerID: "w-a", ShapeID: "W01", MeasurementInstance: "cluster", OperationID: "o"}
		first, second := base, base
		first.RecordType = "opStart"
		second.RecordType, second.OutcomeClass, second.HTTPStatus = "opResult", "api-error", 409
		for _, record := range []Record{first, second} {
			if err := w.Emit(record); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := ParseJournal(out, "tr", decls()); err != nil {
			t.Fatal(err)
		}
	})
}
