package settle

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"syscall"
)

type callKey struct{}

// call carries one worker operation through the request context; wire content is unchanged.
type call struct {
	identity Worker
	id       string
	status   int
}

// recorder is the instrumented transport: status capture, watch observation and the
// classification of informer-internal requests.
type recorder struct {
	next    http.RoundTripper
	journal *JournalWriter
	classes map[string]Worker // "list|watch <path>" of the manifest
	query   func(Query) error
	opened  func(worker string)
	die     func(error)
}

// Path is the request path of one collection.
func Path(t Target) string {
	gvr := Resource(t.Resource)
	path := "/apis/" + gvr.Group + "/" + gvr.Version
	if gvr.Group == "" {
		path = "/api/" + gvr.Version
	}
	if t.Namespace != "" {
		path += "/namespaces/" + t.Namespace
	}
	return path + "/" + t.Resource
}

func requestClasses(plan Plan) map[string]Worker {
	out := map[string]Worker{}
	for _, worker := range plan.Workers {
		if worker.Role != RoleWatch {
			continue
		}
		out["watch "+Path(worker.Scope)] = worker
		list := plan.ControlWorker("informer-list-" + worker.Scope.Resource)
		out["list "+Path(worker.Scope)] = list
	}
	return out
}

func (r *recorder) emit(record Record, identity Worker) {
	record.WorkerID, record.ShapeID, record.MeasurementInstance = identity.ID, identity.Shape, identity.Instance
	if err := r.journal.Emit(record); err != nil {
		r.die(err)
	}
}

func (r *recorder) record(key string, request *http.Request) {
	q := Query{Key: key, Path: request.URL.Path, Raw: request.URL.RawQuery, Canonical: request.URL.Query()}
	for _, values := range q.Canonical {
		slices.Sort(values)
	}
	if err := r.query(q); err != nil {
		r.die(err)
	}
}

// RoundTrip implements http.RoundTripper.
func (r *recorder) RoundTrip(request *http.Request) (*http.Response, error) {
	current, _ := request.Context().Value(callKey{}).(*call)
	if w := request.URL.Query().Get("watch"); w == "true" || w == "1" {
		return r.watch(request, current)
	}
	if current != nil {
		if current.identity.Verb == "list" || strings.HasPrefix(current.identity.ID, "control/canary-read") {
			r.record(current.id, request)
		}
		response, err := r.next.RoundTrip(request)
		if response != nil {
			current.status = response.StatusCode
		}
		return response, err
	}
	identity, ok := r.classes["list "+request.URL.Path]
	if !ok || request.Method != http.MethodGet {
		r.die(fmt.Errorf("request %s %s matches no declared class", request.Method, request.URL.Path))
		return nil, errors.New("unclassified request")
	}
	id, err := NewUUID()
	if err != nil {
		r.die(err)
	}
	r.record(id, request)
	r.emit(Record{RecordType: "opStart", OperationID: id}, identity)
	response, err := r.next.RoundTrip(request)
	finish := func(status int, err error) {
		now, clockErr := MonoNanos()
		if clockErr != nil {
			r.die(clockErr)
		}
		result := outcome(status, err)
		result.OperationID, result.MonoNanos = id, now
		r.emit(result, identity)
	}
	if err != nil {
		finish(0, err)
		return response, err
	}
	status := response.StatusCode
	response.Body = &observed{body: response.Body, done: func(err error, _ bool) { finish(status, err) }}
	return response, nil
}

func (r *recorder) watch(request *http.Request, current *call) (*http.Response, error) {
	var identity Worker
	if current != nil {
		identity = current.identity
	} else {
		var ok bool
		if identity, ok = r.classes["watch "+request.URL.Path]; !ok {
			r.die(fmt.Errorf("watch %s matches no declared class", request.URL.Path))
			return nil, errors.New("unclassified watch")
		}
	}
	id, err := NewUUID()
	if err != nil {
		r.die(err)
	}
	r.record(id, request)
	r.emit(Record{RecordType: "watchStart", WatchAttemptID: id}, identity)
	response, err := r.next.RoundTrip(request)
	now := func() int64 {
		value, err := MonoNanos()
		if err != nil {
			r.die(err)
		}
		return value
	}
	terminal := func(record Record) {
		record.WatchAttemptID = id
		r.emit(record, identity)
	}
	switch {
	case err != nil:
		terminal(Record{RecordType: "watchError", ErrorClass: "roundtrip", MonoNanos: now()})
		return response, err
	case response.StatusCode != http.StatusOK:
		terminal(Record{RecordType: "watchError", ErrorClass: "status", HTTPStatus: int64(response.StatusCode), MonoNanos: now()})
		return response, nil
	}
	terminal(Record{RecordType: "watchOpen", HTTPStatus: http.StatusOK, MonoNanos: now()})
	r.opened(identity.ID)
	response.Body = &observed{body: response.Body, done: func(err error, local bool) {
		record := Record{RecordType: "watchClose", CloseClass: "eof", HTTPStatus: http.StatusOK, MonoNanos: now()}
		switch {
		case local:
			record.CloseClass = "local-close"
		case err != nil:
			record = Record{RecordType: "watchError", ErrorClass: "read", HTTPStatus: http.StatusOK, MonoNanos: record.MonoNanos}
		}
		terminal(record)
	}}
	return response, nil
}

// observed reports the first terminal state of a body without altering its bytes.
type observed struct {
	body io.ReadCloser
	once sync.Once
	done func(err error, localClose bool)
}

func (o *observed) Read(b []byte) (int, error) {
	n, err := o.body.Read(b)
	if err != nil {
		cause := err
		if errors.Is(err, io.EOF) {
			cause = nil
		}
		o.once.Do(func() { o.done(cause, false) })
	}
	return n, err
}

// Close implements io.Closer.
func (o *observed) Close() error {
	o.once.Do(func() { o.done(nil, true) })
	return o.body.Close()
}

// outcome classifies one completed client call.
func outcome(status int, err error) Record {
	r := Record{RecordType: "opResult", HTTPStatus: int64(status)}
	var apiStatus interface{ Status() any }
	var netError net.Error
	switch {
	case err == nil && status >= 200 && status <= 299:
		r.OutcomeClass = "success"
	case status >= 300 || (err == nil && status > 0) || (errors.As(err, &apiStatus) && status > 0):
		r.OutcomeClass = "api-error"
	default:
		r.OutcomeClass = "client-error"
		switch {
		case errors.Is(err, context.Canceled):
			r.ErrorClass = "cancelled"
		case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netError) && netError.Timeout()):
			r.ErrorClass = "timeout"
		case status == 0 && (errors.As(err, &netError) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET)):
			r.ErrorClass = "transport"
		case status >= 200:
			r.ErrorClass = "decode"
		default:
			r.ErrorClass = "other"
		}
	}
	return r
}
