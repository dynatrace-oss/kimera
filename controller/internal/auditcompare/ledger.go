package auditcompare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// Ledger vocabulary.
const (
	KindExact       = "exact"
	KindWindow      = "window"
	MatchAudit403   = "audit-403"
	MatchSSARDenial = "ssar-denial"
	MatchVAPDenial  = "vap-denial"

	closeType    = "close"
	maxRoundTrip = 2 * time.Second
)

// ClockProbe performs one apiserver /readyz GET and returns the response Date header and round-trip time.
type ClockProbe func(ctx context.Context) (date string, roundTrip time.Duration, err error)

// ClockProof records the probe behind a ledger timestamp.
type ClockProof struct {
	Date             string    `json:"date"`
	RoundTripSeconds float64   `json:"roundTripSeconds"`
	HostSendTime     time.Time `json:"hostSendTime"`
	HostReceiveTime  time.Time `json:"hostReceiveTime"`
}

func (p ClockProof) roundTrip() time.Duration {
	return time.Duration(math.Round(p.RoundTripSeconds * float64(time.Second)))
}

func clockMargin(roundTrip time.Duration) time.Duration {
	return time.Duration(math.Ceil(roundTrip.Seconds()))*time.Second + time.Second
}

// ProofBounds returns the conservative apiserver-time interval of one probe.
func ProofBounds(date string, roundTrip time.Duration) (lower, upper time.Time, err error) {
	if roundTrip < 0 || roundTrip > maxRoundTrip {
		return lower, upper, fmt.Errorf("probe round trip %s outside [0, %s]", roundTrip, maxRoundTrip)
	}
	at, err := http.ParseTime(date)
	if err != nil {
		return lower, upper, fmt.Errorf("probe Date %q: %w", date, err)
	}
	margin := clockMargin(roundTrip)
	return at.Add(-margin), at.Add(margin), nil
}

// Expectation is the row-supplied part of a ledger entry. Count is for exact entries, Cause for vap-denial.
type Expectation struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	MatchType   string `json:"matchType"`
	Identity    string `json:"identity"`
	Verb        string `json:"verb"`
	APIGroup    string `json:"apiGroup"`
	Resource    string `json:"resource"`
	Subresource string `json:"subresource"`
	Namespace   string `json:"namespace"`
	Name        string `json:"name"`
	Count       *int   `json:"count,omitempty"`
	Cause       string `json:"cause,omitempty"`
}

// Entry is one expectation with its apiserver-time bounds; ClosedAt is zero for exact entries.
type Entry struct {
	Expectation
	OpenedAt   time.Time   `json:"openedAt"`
	Proof      ClockProof  `json:"clockProof"`
	ClosedAt   time.Time   `json:"-"`
	CloseProof *ClockProof `json:"-"`
}

type closeRecord struct {
	Type       string      `json:"type"`
	ID         string      `json:"id"`
	ClosedAt   string      `json:"closedAt"`
	Proof      *ClockProof `json:"clockProof,omitempty"`
	ClockError string      `json:"clockError,omitempty"`
}

// Ledger holds the usable entries in file order; any integrity error fails the comparison.
type Ledger struct {
	Entries         []Entry
	IntegrityErrors []string
}

var (
	entryKeys = []string{"id", "kind", "matchType", "identity", "verb", "apiGroup", "resource", "subresource", "namespace", "name", "openedAt", "clockProof"}
	proofKeys = []string{"date", "roundTripSeconds", "hostSendTime", "hostReceiveTime"}
)

func validateExpectation(e Expectation, inventory Inventory) error {
	switch {
	case e.ID == "":
		return errors.New("empty id")
	case e.Kind != KindExact && e.Kind != KindWindow:
		return fmt.Errorf("kind %q unknown", e.Kind)
	case e.MatchType != MatchAudit403 && e.MatchType != MatchSSARDenial && e.MatchType != MatchVAPDenial:
		return fmt.Errorf("matchType %q unknown", e.MatchType)
	case e.Kind == KindExact && (e.Count == nil || *e.Count < 1):
		return errors.New("exact entry needs a positive count")
	case e.Kind == KindWindow && e.Count != nil:
		return errors.New("window entry forbids count")
	case e.MatchType != MatchVAPDenial && e.Cause != "":
		return fmt.Errorf("%s forbids cause", e.MatchType)
	case e.MatchType == MatchVAPDenial && !inventory.covers(e.Cause):
		return fmt.Errorf("cause %q outside the admission inventory", e.Cause)
	case hardDenied(e.Verb, e.APIGroup, e.Resource, e.Subresource):
		return errors.New("entry covers a hard-denial category")
	}
	return nil
}

// strictObject decodes one JSON object and rejects duplicate keys, nulls and trailing data.
func strictObject(data []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	object := map[string]json.RawMessage{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, fmt.Errorf("read key: %w", err)
		}
		key, _ := token.(string)
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, fmt.Errorf("read %q: %w", key, err)
		}
		if _, ok := object[key]; ok || string(value) == "null" {
			return nil, fmt.Errorf("duplicate or null field %q", key)
		}
		object[key] = value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, fmt.Errorf("unterminated object: %w", err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data")
	}
	return object, nil
}

func checkKeys(object map[string]json.RawMessage, required []string, optional ...string) error {
	for _, key := range required {
		if _, ok := object[key]; !ok {
			return fmt.Errorf("missing field %q", key)
		}
	}
	for key := range object {
		if !slices.Contains(required, key) && !slices.Contains(optional, key) {
			return fmt.Errorf("unknown field %q", key)
		}
	}
	return nil
}

// checkProof validates a proof object and returns its bounds.
func checkProof(raw json.RawMessage) (proof ClockProof, lower, upper time.Time, err error) {
	object, err := strictObject(raw)
	if err == nil {
		err = checkKeys(object, proofKeys)
	}
	if err == nil {
		err = json.Unmarshal(raw, &proof)
	}
	if err == nil && (proof.HostSendTime.IsZero() || proof.HostReceiveTime.IsZero()) {
		err = errors.New("zero host timestamp")
	}
	if err == nil {
		lower, upper, err = ProofBounds(proof.Date, proof.roundTrip())
	}
	if err != nil {
		err = fmt.Errorf("clockProof: %w", err)
	}
	return proof, lower, upper, err
}

type ledgerState struct {
	inventory Inventory
	entries   []*ledgerLine
	byID      map[string]*ledgerLine
	errs      []string
}

type ledgerLine struct {
	entry         Entry
	valid, closed bool
}

func (s *ledgerState) openWindow(identity, matchType string) *ledgerLine {
	for _, line := range s.entries {
		if line.entry.Kind == KindWindow && !line.closed && line.entry.Identity == identity && line.entry.MatchType == matchType {
			return line
		}
	}
	return nil
}

// conflict reports why e cannot be opened in the current ledger.
func (s *ledgerState) conflict(e Expectation) error {
	if s.byID[e.ID] != nil {
		return fmt.Errorf("duplicate id %q", e.ID)
	}
	if e.Kind == KindWindow {
		if other := s.openWindow(e.Identity, e.MatchType); other != nil {
			return fmt.Errorf("window overlaps open window %q", other.entry.ID)
		}
	}
	return nil
}

func (s *ledgerState) addEntry(data []byte, object map[string]json.RawMessage) error {
	if err := checkKeys(object, entryKeys, "count", "cause"); err != nil {
		return err
	}
	var entry Entry
	if err := json.Unmarshal(data, &entry); err != nil {
		return fmt.Errorf("decode entry: %w", err)
	}
	if _, present := object["cause"]; present && entry.MatchType != MatchVAPDenial {
		return errors.New("forbidden field \"cause\"")
	}
	conflict := s.conflict(entry.Expectation)
	line := &ledgerLine{entry: entry}
	s.entries = append(s.entries, line)
	if s.byID[entry.ID] == nil {
		s.byID[entry.ID] = line
	}
	_, lower, _, err := checkProof(object["clockProof"])
	if err == nil && !entry.OpenedAt.Equal(lower) {
		err = errors.New("openedAt is not the lower bound of its clockProof")
	}
	if err == nil {
		err = validateExpectation(entry.Expectation, s.inventory)
	}
	line.valid = err == nil && conflict == nil
	return errors.Join(conflict, err)
}

func (s *ledgerState) addClose(data []byte, object map[string]json.RawMessage) error {
	_, failed := object["clockError"]
	required := []string{"type", "id", "closedAt", "clockProof"}
	if failed {
		required = []string{"type", "id", "closedAt", "clockError"}
	}
	if err := checkKeys(object, required); err != nil {
		return err
	}
	var record closeRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return fmt.Errorf("decode close: %w", err)
	}
	line := s.byID[record.ID]
	switch {
	case record.Type != closeType:
		return fmt.Errorf("record type %q unknown", record.Type)
	case line == nil || line.entry.Kind != KindWindow:
		return fmt.Errorf("close without open window %q", record.ID)
	case line.closed:
		return fmt.Errorf("window %q closed twice", record.ID)
	}
	line.closed = true
	valid := line.valid
	line.valid = false
	if failed {
		return fmt.Errorf("window %q close probe failed: %s", record.ID, record.ClockError)
	}
	proof, _, upper, err := checkProof(object["clockProof"])
	if err != nil {
		return err
	}
	closedAt, err := time.Parse(time.RFC3339Nano, record.ClosedAt)
	switch {
	case err != nil:
		return fmt.Errorf("closedAt: %w", err)
	case !closedAt.Equal(upper):
		return errors.New("closedAt is not the upper bound of its clockProof")
	case closedAt.Before(line.entry.OpenedAt):
		return fmt.Errorf("window %q closes before it opens", record.ID)
	}
	line.entry.ClosedAt, line.entry.CloseProof, line.valid = closedAt, &proof, valid
	return nil
}

func scanLedger(data []byte, inventory Inventory) *ledgerState {
	state := &ledgerState{inventory: inventory, byID: map[string]*ledgerLine{}}
	number := 0
	for text := range strings.Lines(string(data)) {
		number++
		line, complete := strings.CutSuffix(text, "\n")
		object, err := strictObject([]byte(line))
		if err == nil && !complete {
			err = errors.New("partial final line")
		}
		if err == nil {
			if _, isClose := object["type"]; isClose {
				err = state.addClose([]byte(line), object)
			} else {
				err = state.addEntry([]byte(line), object)
			}
		}
		if err != nil {
			state.errs = append(state.errs, fmt.Sprintf("ledger line %d: %v", number, err))
		}
	}
	return state
}

// ParseLedger reads a completed ledger. Integrity errors are collected in the Ledger;
// the returned error reports only a failed read.
func ParseLedger(r io.Reader, inventory Inventory) (*Ledger, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read ledger: %w", err)
	}
	state := scanLedger(data, inventory)
	ledger := &Ledger{IntegrityErrors: state.errs}
	for _, line := range state.entries {
		if line.entry.Kind == KindWindow && !line.closed {
			ledger.IntegrityErrors = append(ledger.IntegrityErrors, fmt.Sprintf("window %q is not closed", line.entry.ID))
			continue
		}
		if line.valid {
			ledger.Entries = append(ledger.Entries, line.entry)
		}
	}
	return ledger, nil
}

// ReadLedger is ParseLedger on a file; a missing file is an error.
func ReadLedger(path string, inventory Inventory) (*Ledger, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read ledger: %w", err)
	}
	return ParseLedger(bytes.NewReader(data), inventory)
}

// LedgerWriter appends to a ledger file and never rewrites a line.
type LedgerWriter struct {
	mu        sync.Mutex
	path      string
	inventory Inventory
	probe     ClockProbe
}

// NewLedgerWriter returns a writer; the file is created on the first append.
func NewLedgerWriter(path string, inventory Inventory, probe ClockProbe) *LedgerWriter {
	return &LedgerWriter{path: path, inventory: inventory, probe: probe}
}

func (w *LedgerWriter) state() (*ledgerState, error) {
	data, err := os.ReadFile(w.path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("read ledger: %w", err)
	}
	return scanLedger(data, w.inventory), nil
}

func (w *LedgerWriter) clock(ctx context.Context) (proof ClockProof, lower, upper time.Time, err error) {
	send := time.Now().UTC()
	date, roundTrip, err := w.probe(ctx)
	receive := time.Now().UTC()
	if err != nil {
		return proof, lower, upper, err // recorded verbatim as clockError
	}
	lower, upper, err = ProofBounds(date, roundTrip)
	proof = ClockProof{Date: date, RoundTripSeconds: roundTrip.Seconds(), HostSendTime: send, HostReceiveTime: receive}
	return proof, lower, upper, err
}

// Append validates e, probes the apiserver clock and appends the entry. Call it before inducing traffic.
func (w *LedgerWriter) Append(ctx context.Context, e Expectation) (Entry, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := validateExpectation(e, w.inventory); err != nil {
		return Entry{}, fmt.Errorf("ledger entry %q: %w", e.ID, err)
	}
	state, err := w.state()
	if err != nil {
		return Entry{}, err
	}
	if err := state.conflict(e); err != nil {
		return Entry{}, fmt.Errorf("ledger entry %q: %w", e.ID, err)
	}
	proof, lower, _, err := w.clock(ctx)
	if err != nil {
		return Entry{}, fmt.Errorf("ledger entry %q: %w", e.ID, err)
	}
	entry := Entry{Expectation: e, OpenedAt: lower, Proof: proof}
	return entry, w.write(entry)
}

// Close appends the close record of a window after its traffic. A failed probe still appends
// a record carrying clockError, and returns the probe error.
func (w *LedgerWriter) Close(ctx context.Context, id string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	state, err := w.state()
	if err != nil {
		return err
	}
	line := state.byID[id]
	if line == nil || line.entry.Kind != KindWindow || line.closed {
		return fmt.Errorf("close %q: no open window", id)
	}
	proof, _, upper, probeErr := w.clock(ctx)
	if probeErr != nil {
		return errors.Join(fmt.Errorf("close %q: %w", id, probeErr),
			w.write(closeRecord{Type: closeType, ID: id, ClockError: probeErr.Error()}))
	}
	return w.write(closeRecord{Type: closeType, ID: id, ClosedAt: upper.Format(time.RFC3339Nano), Proof: &proof})
}

func (w *LedgerWriter) write(record any) (err error) {
	data, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode ledger record: %w", err)
	}
	file, err := os.OpenFile(w.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open ledger: %w", err)
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	if _, err := file.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("append ledger: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync ledger: %w", err)
	}
	return nil
}
