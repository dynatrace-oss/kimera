package probeproto

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"slices"
	"unicode/utf8"
)

// ErrInvalid marks input that breaks the closed kimera-probe/v1 schema.
var ErrInvalid = errors.New("invalid probe document")

// Closed syntax, mirrors probes/protocol/codec.go:18-25.
var (
	operationIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hexDigestPattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hostPattern        = regexp.MustCompile(`^[a-z0-9]([a-z0-9.:-]*[a-z0-9])?$`)
	pathPattern        = regexp.MustCompile(`^/([A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]*$`)
	dotSegmentPattern  = regexp.MustCompile(`(^|/)\.\.?(/|$)`)
	maskPattern        = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

// Closed value sets and bounds, mirror probes/protocol/codec.go:25-26 and decodeResult.
var (
	boundaries = []string{"containerd_socket", "crio_socket", "dev_kmsg", "dev_mem", "docker_socket", "proc_sys_write", "root_filesystem_write", "service_account_token", "sys_write"}
	errorCodes = []ErrorCode{CodeInternalError, CodeProbeMismatch, CodeRequestEncoding, CodeRequestMissing, CodeRequestNoncanonical, CodeRequestNotObject, CodeRequestTooLarge, CodeSchemaInvalid, CodeVersionUnsupported}
	connects   = []string{"connected", "dns_failure", "other", "refused", "timeout", "unreachable"}
)

const (
	maxHostRunes        = 253 // DNS name limit, codec.go:31
	maxPathRunes        = 256 // codec.go:36
	minPort             = 1
	maxPort             = math.MaxUint16
	minAttempts         = 1
	maxAttempts         = 100
	minHTTPStatus       = 100
	maxHTTPStatus       = 599
	minPID              = 1
	maxPID              = 4194304
	minVisibleProcesses = 1
	maxVisibleProcesses = 100000
	maxUID              = math.MaxUint32
)

var (
	requestMembers  = []string{"deadline_ms", "invocation_digest", "operation_id", "params", "probe", "version"}
	responseCommon  = []string{"binary", "outcome", "request_sha256", "version"}
	binaryValues    = []string{BinaryCapabilities, BinaryConnectivity, BinaryFileBoundary, BinaryProcesses}
	httpResponses   = []string{"header_limit", "invalid", "none", "received", "timeout"}
	pathResults     = []string{"absent", "denied", "permitted", "unknown"}
	seccompStates   = []string{"disabled", "filter", "strict"}
	validHostTokens = func(host string) bool {
		return utf8.RuneCountInString(host) <= maxHostRunes && hostPattern.MatchString(host)
	}
	validPathToken = func(path string) bool {
		return utf8.RuneCountInString(path) <= maxPathRunes && pathPattern.MatchString(path) && !dotSegmentPattern.MatchString(path)
	}
)

func oneOf(values ...string) func(string) bool {
	return func(value string) bool { return slices.Contains(values, value) }
}

func invalid(what string) error { return fmt.Errorf("%s: %w", what, ErrInvalid) }

// oneValue returns the single JSON value of raw; duplicate names and trailing tokens fail.
func oneValue(raw []byte) (jsontext.Value, error) {
	decoder := jsontext.NewDecoder(bytes.NewReader(raw))
	value, err := decoder.ReadValue()
	if err != nil {
		return nil, fmt.Errorf("read value: %w: %w", ErrInvalid, err)
	}
	value = value.Clone()
	if _, err := decoder.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, invalid("trailing data")
	}
	return value, nil
}

// isCanonical reports whether raw is the RFC 8785 form of its own value.
func isCanonical(raw []byte) (bool, error) {
	canonical := jsontext.Value(bytes.Clone(raw))
	if err := canonical.Canonicalize(); err != nil {
		return false, fmt.Errorf("canonicalize: %w: %w", ErrInvalid, err)
	}
	return bytes.Equal(canonical, raw), nil
}

// members returns an object with exactly the required and optional member names.
func members(value jsontext.Value, what string, required []string, optional ...string) (map[string]jsontext.Value, error) {
	if value.Kind() != '{' {
		return nil, invalid(what + " is not an object")
	}
	var object map[string]jsontext.Value
	if err := json.Unmarshal(value, &object); err != nil {
		return nil, fmt.Errorf("%s: %w: %w", what, ErrInvalid, err)
	}
	for _, name := range required {
		if _, ok := object[name]; !ok {
			return nil, invalid(fmt.Sprintf("%s missing %q", what, name))
		}
	}
	for name := range object {
		if !slices.Contains(required, name) && !slices.Contains(optional, name) {
			return nil, invalid(fmt.Sprintf("%s has unknown %q", what, name))
		}
	}
	return object, nil
}

// reader reads typed members and keeps the first failure.
type reader struct{ err error }

func (r *reader) record(err error) {
	if r.err == nil {
		r.err = err
	}
}

func (r *reader) fail(what string) { r.record(invalid(what)) }

func (r *reader) object(value jsontext.Value, what string, required []string, optional ...string) map[string]jsontext.Value {
	object, err := members(value, what, required, optional...)
	r.record(err)
	return object
}

func (r *reader) str(value jsontext.Value, what string, valid func(string) bool) string {
	var text string
	if value.Kind() != '"' || json.Unmarshal(value, &text) != nil || (valid != nil && !valid(text)) {
		r.fail(what)
		return ""
	}
	return text
}

func (r *reader) integer(value jsontext.Value, what string, lo, hi int64) int64 {
	var number int64
	if value.Kind() != '0' || json.Unmarshal(value, &number) != nil || number < lo || number > hi {
		r.fail(what)
		return 0
	}
	return number
}

func (r *reader) boolean(value jsontext.Value, what string) bool {
	var flag bool
	if (value.Kind() != 't' && value.Kind() != 'f') || json.Unmarshal(value, &flag) != nil {
		r.fail(what)
	}
	return flag
}

// EncodeRequest validates req and returns its canonical RFC 8785 bytes.
func EncodeRequest(req Request) ([]byte, error) {
	if BinaryFor(req.Probe) == "" {
		return nil, invalid("unknown probe")
	}
	params := map[string]any{}
	switch req.Probe {
	case ProbeTCP:
		params = map[string]any{"host": req.Params.Host, "port": req.Params.Port}
	case ProbeHTTP:
		params = map[string]any{"host": req.Params.Host, "path": req.Params.Path, "port": req.Params.Port}
	case ProbeFileBoundary:
		params = map[string]any{"boundary": req.Params.Boundary}
	}
	raw, err := json.Marshal(map[string]any{
		"deadline_ms": req.DeadlineMS, "invocation_digest": req.InvocationDigest, "operation_id": req.OperationID,
		"params": params, "probe": req.Probe, "version": req.Version,
	}, json.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	canonical := jsontext.Value(raw)
	if err := canonical.Canonicalize(); err != nil {
		return nil, fmt.Errorf("canonicalize request: %w", err)
	}
	decoded, err := decodeRequest(canonical)
	if err != nil {
		return nil, err
	}
	if decoded != req {
		return nil, invalid("request carries members outside its probe")
	}
	return canonical, nil
}

func decodeRequest(raw []byte) (Request, error) {
	if len(raw) > MaxRequestBytes {
		return Request{}, invalid("request too large")
	}
	value, err := oneValue(raw)
	if err != nil {
		return Request{}, err
	}
	canonical, err := isCanonical(raw)
	if err != nil {
		return Request{}, err
	}
	if !canonical {
		return Request{}, invalid("request is not canonical")
	}
	r := &reader{}
	o := r.object(value, "request", requestMembers)
	req := Request{
		Version:          r.str(o["version"], "version", oneOf(Version)),
		Probe:            r.str(o["probe"], "probe", func(p string) bool { return BinaryFor(p) != "" }),
		OperationID:      r.str(o["operation_id"], "operation_id", operationIDPattern.MatchString),
		InvocationDigest: r.str(o["invocation_digest"], "invocation_digest", hexDigestPattern.MatchString),
		DeadlineMS:       int(r.integer(o["deadline_ms"], "deadline_ms", DeadlineMS, DeadlineMS)),
	}
	req.Params = decodeParams(r, req.Probe, o["params"])
	if r.err != nil {
		return Request{}, r.err
	}
	return req, nil
}

func decodeParams(r *reader, probe string, value jsontext.Value) Params {
	port := func(v jsontext.Value) int { return int(r.integer(v, "port", minPort, maxPort)) }
	switch probe {
	case ProbeTCP:
		p := r.object(value, "params", []string{"host", "port"})
		return Params{Host: r.str(p["host"], "host", validHostTokens), Port: port(p["port"])}
	case ProbeHTTP:
		p := r.object(value, "params", []string{"host", "path", "port"})
		return Params{Host: r.str(p["host"], "host", validHostTokens), Path: r.str(p["path"], "path", validPathToken), Port: port(p["port"])}
	case ProbeFileBoundary:
		p := r.object(value, "params", []string{"boundary"})
		return Params{Boundary: r.str(p["boundary"], "boundary", oneOf(boundaries...))}
	default:
		r.object(value, "params", nil)
		return Params{}
	}
}

// DecodeResponse binds raw to the request bytes it answers and returns the typed response.
// A rejected response returns Outcome rejected. It never returns a pass.
func DecodeResponse(raw, request []byte) (Response, error) {
	sent, err := decodeRequest(request)
	if err != nil {
		return Response{}, fmt.Errorf("sent request: %w", err)
	}
	response, err := decodeResponse(raw)
	if err != nil {
		return Response{}, err
	}
	sum := sha256.Sum256(request)
	if response.RequestSHA256 != hex.EncodeToString(sum[:]) {
		return Response{}, invalid("request hash mismatch")
	}
	mismatch := response.Error != nil && response.Error.Code == CodeProbeMismatch
	if !mismatch && (response.Binary != BinaryFor(sent.Probe) || (response.Outcome == OutcomeCompleted && response.Probe != sent.Probe)) {
		return Response{}, invalid("response of another probe")
	}
	return response, nil
}

func decodeResponse(raw []byte) (Response, error) {
	if len(raw) > MaxResponseBytes {
		return Response{}, invalid("response too large")
	}
	value, err := oneValue(raw)
	if err != nil {
		return Response{}, err
	}
	canonical, err := isCanonical(raw)
	if err != nil {
		return Response{}, err
	}
	if !canonical {
		return Response{}, invalid("response is not canonical")
	}
	r := &reader{}
	o := r.object(value, "response", responseCommon, "error", "probe", "result")
	res := Response{
		Version:       r.str(o["version"], "version", oneOf(Version)),
		Binary:        r.str(o["binary"], "binary", oneOf(binaryValues...)),
		RequestSHA256: r.str(o["request_sha256"], "request_sha256", hexDigestPattern.MatchString),
		Outcome:       r.str(o["outcome"], "outcome", oneOf(OutcomeCompleted, OutcomeRejected)),
	}
	if r.err != nil {
		return Response{}, r.err
	}
	if res.Outcome == OutcomeRejected {
		r.object(value, "rejected response", append(slices.Clone(responseCommon), "error"))
		e := r.object(o["error"], "error", []string{"code"})
		code := r.str(e["code"], "code", func(c string) bool { return slices.Contains(errorCodes, ErrorCode(c)) })
		res.Error = &ResponseError{Code: ErrorCode(code)}
		return res, r.err
	}
	r.object(value, "completed response", append(slices.Clone(responseCommon), "probe", "result"))
	res.Probe = r.str(o["probe"], "probe", func(p string) bool { return BinaryFor(p) == res.Binary })
	if r.err == nil {
		res.Result = decodeResult(r, res.Probe, o["result"])
	}
	if r.err != nil {
		return Response{}, r.err
	}
	return res, nil
}

func decodeResult(r *reader, probe string, value jsontext.Value) any {
	attempts := func(v jsontext.Value) int { return int(r.integer(v, "attempts", minAttempts, maxAttempts)) }
	connect := oneOf(connects...)
	switch probe {
	case ProbeTCP:
		o := r.object(value, "result", []string{"attempts", "connect"})
		return &TCPResult{Attempts: attempts(o["attempts"]), Connect: r.str(o["connect"], "connect", connect)}
	case ProbeHTTP:
		o := r.object(value, "result", []string{"attempts", "connect"}, "response", "status")
		result := &HTTPResult{Attempts: attempts(o["attempts"]), Connect: r.str(o["connect"], "connect", connect)}
		_, hasResponse := o["response"]
		_, hasStatus := o["status"]
		if hasResponse != (result.Connect == "connected") {
			r.fail("response presence")
		}
		if hasResponse {
			result.Response = r.str(o["response"], "response", oneOf(httpResponses...))
		}
		if hasStatus != (result.Response == "received") {
			r.fail("status presence")
		}
		if hasStatus {
			result.Status = int(r.integer(o["status"], "status", minHTTPStatus, maxHTTPStatus))
		}
		return result
	case ProbeFileBoundary:
		o := r.object(value, "result", []string{"path_result"})
		return &FileBoundaryResult{PathResult: r.str(o["path_result"], "path_result", oneOf(pathResults...))}
	case ProbeCapabilities:
		o := r.object(value, "result", []string{"cap_bounding", "cap_effective", "cap_permitted", "no_new_privs", "seccomp", "uid"})
		return &CapabilitiesResult{
			CapBounding:  r.str(o["cap_bounding"], "cap_bounding", maskPattern.MatchString),
			CapEffective: r.str(o["cap_effective"], "cap_effective", maskPattern.MatchString),
			CapPermitted: r.str(o["cap_permitted"], "cap_permitted", maskPattern.MatchString),
			NoNewPrivs:   r.boolean(o["no_new_privs"], "no_new_privs"),
			Seccomp:      r.str(o["seccomp"], "seccomp", oneOf(seccompStates...)),
			UID:          uint32(r.integer(o["uid"], "uid", 0, maxUID)),
		}
	case ProbeProcesses:
		o := r.object(value, "result", []string{"pid", "visible_processes"})
		return &ProcessesResult{
			PID:              int(r.integer(o["pid"], "pid", minPID, maxPID)),
			VisibleProcesses: int(r.integer(o["visible_processes"], "visible_processes", minVisibleProcesses, maxVisibleProcesses)),
		}
	}
	r.fail("result probe")
	return nil
}
