package settle

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SchemaVersion is the only accepted journal schema.
const SchemaVersion = "kimera-settle-journal/v1"

// MaxRecordBytes is the linux atomic pipe write boundary, newline included.
const MaxRecordBytes = 4096

// Record is one journal line; only the fields of its RecordType are serialized.
type Record struct {
	RecordType, TrialID                    string
	JournalSeq                             int64
	WorkerID, ShapeID, MeasurementInstance string
	MonoNanos                              int64
	WallUTC                                string
	OperationID, WatchAttemptID            string
	OutcomeClass, ErrorClass, CloseClass   string
	HTTPStatus                             int64
}

var commonFields = []string{"schemaVersion", "recordType", "trialId", "journalSeq", "workerId", "shapeId", "measurementInstance", "monoNanos", "wallUTC"}

var typeFields = map[string][]string{
	"opStart":    {"operationId"},
	"opResult":   {"operationId", "outcomeClass", "httpStatus", "errorClass"},
	"watchStart": {"watchAttemptId"},
	"watchOpen":  {"watchAttemptId", "httpStatus"},
	"watchClose": {"watchAttemptId", "httpStatus", "closeClass"},
	"watchError": {"watchAttemptId", "httpStatus", "errorClass"},
}

func (r Record) fields() map[string]any {
	all := map[string]any{
		"schemaVersion": SchemaVersion, "recordType": r.RecordType, "trialId": r.TrialID, "journalSeq": r.JournalSeq,
		"workerId": r.WorkerID, "shapeId": r.ShapeID, "measurementInstance": r.MeasurementInstance, "monoNanos": r.MonoNanos,
		"wallUTC": r.WallUTC, "operationId": r.OperationID, "watchAttemptId": r.WatchAttemptID, "outcomeClass": r.OutcomeClass,
		"errorClass": r.ErrorClass, "closeClass": r.CloseClass, "httpStatus": r.HTTPStatus,
	}
	out := map[string]any{}
	for _, key := range append(slices.Clone(commonFields), typeFields[r.RecordType]...) {
		out[key] = all[key]
	}
	return out
}

// JournalWriter serializes records under one mutex with one write call per line.
type JournalWriter struct {
	mu    sync.Mutex
	trial string
	seq   int64
	write func([]byte) (int, error)
	clock func() (int64, error)
}

// NewJournalWriter builds the single writer of one probe process.
func NewJournalWriter(trial string, write func([]byte) (int, error), clock func() (int64, error)) *JournalWriter {
	return &JournalWriter{trial: trial, write: write, clock: clock}
}

// Emit writes one record; a zero MonoNanos is stamped before the mutex is taken.
// Any error is journal corruption and the probe must exit.
func (w *JournalWriter) Emit(r Record) error {
	if r.MonoNanos == 0 {
		now, err := w.clock()
		if err != nil {
			return fmt.Errorf("journal clock: %w", err)
		}
		r.MonoNanos = now
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seq++
	r.TrialID, r.JournalSeq, r.WallUTC = w.trial, w.seq, time.Now().UTC().Format(time.RFC3339Nano)
	line, err := json.Marshal(r.fields())
	if err != nil {
		return fmt.Errorf("encode journal record: %w", err)
	}
	line = append(line, '\n')
	if len(line) > MaxRecordBytes {
		return fmt.Errorf("journal record of %d bytes exceeds %d", len(line), MaxRecordBytes)
	}
	n, err := w.write(line)
	if err != nil {
		return fmt.Errorf("write journal record: %w", err)
	}
	if n != len(line) {
		return fmt.Errorf("write journal record: %w", io.ErrShortWrite)
	}
	return nil
}

// Declaration is the manifest assignment of one worker ID.
type Declaration struct {
	Shape, Instance, Verb string
}

// Declarations maps every declared worker ID to its shape and instance.
type Declarations map[string]Declaration

// Op is one operation bracket; a nil Result is an incomplete outcome.
type Op struct {
	Start  Record
	Result *Record
}

// OpenAt reports whether no committed outcome existed at t0; equality never proves it.
func (o Op) OpenAt(t0 int64) bool {
	return o.Start.MonoNanos < t0 && (o.Result == nil || o.Result.MonoNanos > t0)
}

// SucceededBefore reports a committed success pair strictly before t0.
func (o Op) SucceededBefore(t0 int64) bool {
	return o.Result != nil && o.Result.OutcomeClass == "success" && o.Result.MonoNanos < t0
}

// Watch is one watch-attempt bracket.
type Watch struct {
	Start          Record
	Open, Terminal *Record
}

// OpenAt is the strict WF bracket-open rule.
func (w Watch) OpenAt(t0 int64) bool {
	return w.Open != nil && w.Open.MonoNanos < t0 && (w.Terminal == nil || w.Terminal.MonoNanos > t0)
}

// Journal is the validated bracket table.
type Journal struct {
	Ops     []*Op
	Watches []*Watch
}

// Incomplete counts brackets without a close at EOF.
func (j Journal) Incomplete() int {
	count := 0
	for _, op := range j.Ops {
		if op.Result == nil {
			count++
		}
	}
	for _, watch := range j.Watches {
		if watch.Terminal == nil {
			count++
		}
	}
	return count
}

var integer = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

// decodeFlat decodes one flat JSON object, rejecting duplicate keys and nested values.
func decodeFlat(line []byte) (map[string]any, error) {
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.UseNumber()
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	out := map[string]any{}
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return nil, fmt.Errorf("decode key: %w", err)
		}
		value, err := decoder.Token()
		if err != nil {
			return nil, fmt.Errorf("decode value: %w", err)
		}
		if _, nested := value.(json.Delim); nested {
			return nil, errors.New("nested value")
		}
		name, _ := key.(string)
		if _, ok := out[name]; ok {
			return nil, fmt.Errorf("duplicate key %q", name)
		}
		out[name] = value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, fmt.Errorf("unterminated object: %w", err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data")
	}
	return out, nil
}

func decodeRecord(line []byte) (Record, error) {
	var r Record
	object, err := decodeFlat(line)
	if err != nil {
		return r, err
	}
	kind, _ := object["recordType"].(string)
	extra, ok := typeFields[kind]
	if !ok {
		return r, fmt.Errorf("unknown recordType %q", kind)
	}
	expected := append(slices.Clone(commonFields), extra...)
	if len(object) != len(expected) {
		return r, fmt.Errorf("%s has %d fields, want %d", kind, len(object), len(expected))
	}
	var schema string
	texts := map[string]*string{
		"schemaVersion": &schema, "recordType": &r.RecordType, "trialId": &r.TrialID, "workerId": &r.WorkerID, "shapeId": &r.ShapeID,
		"measurementInstance": &r.MeasurementInstance, "wallUTC": &r.WallUTC, "operationId": &r.OperationID,
		"watchAttemptId": &r.WatchAttemptID, "outcomeClass": &r.OutcomeClass, "errorClass": &r.ErrorClass, "closeClass": &r.CloseClass,
	}
	numbers := map[string]*int64{"journalSeq": &r.JournalSeq, "monoNanos": &r.MonoNanos, "httpStatus": &r.HTTPStatus}
	for _, key := range expected {
		value, ok := object[key]
		if !ok {
			return r, fmt.Errorf("missing field %q", key)
		}
		if target, ok := numbers[key]; ok {
			number, isNumber := value.(json.Number)
			if !isNumber || !integer.MatchString(number.String()) {
				return r, fmt.Errorf("%s is not an integer", key)
			}
			if *target, err = strconv.ParseInt(number.String(), 10, 64); err != nil {
				return r, fmt.Errorf("%s: %w", key, err)
			}
			continue
		}
		text, isText := value.(string)
		// errorClass is the only text field that may be empty.
		if !isText || (text == "" && key != "errorClass") {
			return r, fmt.Errorf("%s is not a nonempty string", key)
		}
		*texts[key] = text
	}
	if schema != SchemaVersion {
		return r, fmt.Errorf("schemaVersion %q", schema)
	}
	if _, err := time.Parse(time.RFC3339Nano, r.WallUTC); err != nil {
		return r, fmt.Errorf("wallUTC: %w", err)
	}
	if r.MonoNanos <= 0 {
		return r, errors.New("monoNanos is not positive")
	}
	return r, classes(r)
}

func classes(r Record) error {
	ok := true
	switch r.RecordType {
	case "opResult":
		success := r.HTTPStatus >= 200 && r.HTTPStatus <= 299
		switch r.OutcomeClass {
		case "success":
			ok = success && r.ErrorClass == ""
		case "api-error":
			ok = !success && r.HTTPStatus > 0 && r.ErrorClass == ""
		case "client-error":
			ok = slices.Contains([]string{"transport", "timeout", "cancelled", "decode", "other"}, r.ErrorClass)
		default:
			ok = false
		}
	case "watchOpen":
		ok = r.HTTPStatus == 200
	case "watchClose":
		ok = r.HTTPStatus == 200 && (r.CloseClass == "eof" || r.CloseClass == "local-close")
	case "watchError":
		ok = slices.Contains([]string{"roundtrip", "status", "read", "decode", "other"}, r.ErrorClass)
	}
	if !ok {
		return fmt.Errorf("%s has inconsistent outcome fields", r.RecordType)
	}
	return nil
}

func sameOrigin(a, b Record) bool {
	return a.WorkerID == b.WorkerID && a.ShapeID == b.ShapeID && a.MeasurementInstance == b.MeasurementInstance
}

// ParseJournal validates schema, contiguity, declarations and the bracket table.
func ParseJournal(data []byte, trial string, declared Declarations) (Journal, error) {
	var journal Journal
	ops, watches := map[string]*Op{}, map[string]*Watch{}
	for number := int64(1); len(data) > 0; number++ {
		end := bytes.IndexByte(data, '\n')
		if end < 0 {
			return Journal{}, fmt.Errorf("journal line %d: partial final line", number)
		}
		line := data[:end]
		data = data[end+1:]
		fail := func(format string, args ...any) (Journal, error) {
			return Journal{}, fmt.Errorf("journal line %d: "+format, append([]any{number}, args...)...)
		}
		if len(line)+1 > MaxRecordBytes {
			return fail("oversize record")
		}
		r, err := decodeRecord(line)
		if err != nil {
			return fail("%w", err)
		}
		d, ok := declared[r.WorkerID]
		switch {
		case r.JournalSeq != number:
			return fail("journalSeq %d", r.JournalSeq)
		case r.TrialID != trial:
			return fail("trialId %q", r.TrialID)
		case !ok || d.Shape != r.ShapeID || d.Instance != r.MeasurementInstance:
			return fail("undeclared worker/shape/instance %s/%s/%s", r.WorkerID, r.ShapeID, r.MeasurementInstance)
		}
		if strings.HasPrefix(r.RecordType, "op") {
			op := ops[r.OperationID]
			if r.RecordType == "opStart" {
				if op != nil {
					return fail("duplicate operation start")
				}
				op = &Op{Start: r}
				ops[r.OperationID] = op
				journal.Ops = append(journal.Ops, op)
				continue
			}
			if op == nil || op.Result != nil || !sameOrigin(op.Start, r) || r.MonoNanos < op.Start.MonoNanos {
				return fail("opResult without matching open start")
			}
			result := r
			op.Result = &result
			continue
		}
		watch := watches[r.WatchAttemptID]
		if r.RecordType == "watchStart" {
			if watch != nil {
				return fail("duplicate watch start")
			}
			watch = &Watch{Start: r}
			watches[r.WatchAttemptID] = watch
			journal.Watches = append(journal.Watches, watch)
			continue
		}
		if watch == nil || watch.Terminal != nil || !sameOrigin(watch.Start, r) || r.MonoNanos < watch.Start.MonoNanos {
			return fail("%s without matching open bracket", r.RecordType)
		}
		record := r
		switch r.RecordType {
		case "watchOpen":
			if watch.Open != nil {
				return fail("duplicate watch open")
			}
			watch.Open = &record
		default:
			if (r.RecordType == "watchClose" && watch.Open == nil) || (watch.Open != nil && r.MonoNanos < watch.Open.MonoNanos) {
				return fail("%s precedes its open", r.RecordType)
			}
			watch.Terminal = &record
		}
	}
	return journal, nil
}

// Query is the keyed list/watch query-parameter record of one attempt.
type Query struct {
	Key       string              `json:"key"`
	Path      string              `json:"path"`
	Raw       string              `json:"rawQuery"`
	Canonical map[string][]string `json:"query"`
}

// CheckQueries requires a keyed query record for every watch attempt and every resolved list operation.
// An operation without a result was cut off by the probe kill and may not have reached the query writer.
func (j Journal) CheckQueries(queries map[string]Query, declared Declarations) error {
	for _, watch := range j.Watches {
		if _, ok := queries[watch.Start.WatchAttemptID]; !ok {
			return fmt.Errorf("watch attempt %s has no query record", watch.Start.WatchAttemptID)
		}
	}
	for _, op := range j.Ops {
		if op.Result == nil {
			continue
		}
		if _, ok := queries[op.Start.OperationID]; !ok && declared[op.Start.WorkerID].Verb == "list" {
			return fmt.Errorf("list operation %s has no query record", op.Start.OperationID)
		}
	}
	return nil
}

// WatchValid applies the strict WF state rule to one measurement watch worker.
func (j Journal) WatchValid(worker, minor string, t0 int64, queries map[string]Query) error {
	attempts := []*Watch{}
	for _, watch := range j.Watches {
		if watch.Start.WorkerID == worker {
			attempts = append(attempts, watch)
		}
	}
	sort.SliceStable(attempts, func(a, b int) bool { return attempts[a].Start.MonoNanos < attempts[b].Start.MonoNanos })
	opened, covered := false, false
	for index, watch := range attempts {
		ended := watch.Terminal != nil && watch.Terminal.MonoNanos <= t0
		switch {
		case watch.Open != nil:
			opened = true
			if ended {
				return fmt.Errorf("%s: watch ended at or before t0 after opening", worker)
			}
			covered = covered || watch.OpenAt(t0)
		case ended:
			q := queries[watch.Start.WatchAttemptID].Canonical
			tied := len(attempts) > 1 && attempts[1].Start.MonoNanos == watch.Start.MonoNanos
			fallback := !opened && index == 0 && !tied && minor == "1.30" &&
				watch.Terminal.RecordType == "watchError" && watch.Terminal.ErrorClass == "status" && watch.Terminal.HTTPStatus == 422 &&
				slices.Equal(q["sendInitialEvents"], []string{"true"}) && slices.Equal(q["resourceVersionMatch"], []string{"NotOlderThan"})
			if !fallback {
				return fmt.Errorf("%s: pre-open watch failure is initialization instability", worker)
			}
		}
	}
	if !covered {
		return fmt.Errorf("%s: no watch open at t0", worker)
	}
	return nil
}
