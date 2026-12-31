// Package probeproto is the controller side of the kimera-probe/v1 wire contract.
// Types mirror probes/protocol/protocol.go in the probe SDK; the SDK is not imported.
package probeproto

// Version is the only accepted protocol version.
const Version = "kimera-probe/v1"

// Wire limits and variable names. Values mirror probes/protocol/protocol.go:9-12.
const (
	MaxRequestBytes  = 2048
	MaxResponseBytes = 3072
	DeadlineMS       = 10000
	RequestEnv       = "KIMERA_PROBE_REQUEST"
)

// Probe names, mirror probes/protocol/protocol.go:17-21.
const (
	ProbeCapabilities = "capabilities"
	ProbeFileBoundary = "file_boundary"
	ProbeHTTP         = "http"
	ProbeProcesses    = "processes"
	ProbeTCP          = "tcp"
)

// Binary names, mirror probes/protocol/protocol.go:26-29.
const (
	BinaryCapabilities = "capabilities"
	BinaryConnectivity = "connectivity"
	BinaryFileBoundary = "file_boundary"
	BinaryProcesses    = "processes"
)

// Response outcomes, mirror probes/protocol/protocol.go:34-35.
const (
	OutcomeCompleted = "completed"
	OutcomeRejected  = "rejected"
)

// ErrorCode is a member of the closed rejection list.
type ErrorCode string

// Rejection codes, mirror probes/protocol/protocol.go:43-51.
const (
	CodeRequestMissing      ErrorCode = "request_missing"
	CodeRequestTooLarge     ErrorCode = "request_too_large"
	CodeRequestEncoding     ErrorCode = "request_encoding"
	CodeRequestNotObject    ErrorCode = "request_not_object"
	CodeVersionUnsupported  ErrorCode = "version_unsupported"
	CodeSchemaInvalid       ErrorCode = "schema_invalid"
	CodeProbeMismatch       ErrorCode = "probe_mismatch"
	CodeRequestNoncanonical ErrorCode = "request_noncanonical"
	CodeInternalError       ErrorCode = "internal_error"
)

// BinaryFor returns the binary that serves a probe, or "" for an unknown probe.
func BinaryFor(probe string) string {
	switch probe {
	case ProbeHTTP, ProbeTCP:
		return BinaryConnectivity
	case ProbeCapabilities, ProbeFileBoundary, ProbeProcesses:
		return probe
	}
	return ""
}

// Request is one validated probe request.
type Request struct {
	Version          string `json:"version"`
	Probe            string `json:"probe"`
	OperationID      string `json:"operation_id"`
	InvocationDigest string `json:"invocation_digest"`
	DeadlineMS       int    `json:"deadline_ms"`
	Params           Params `json:"params"`
}

// Params holds the members allowed for the request probe; all others stay zero.
type Params struct {
	Host     string `json:"host,omitzero"`
	Port     int    `json:"port,omitzero"`
	Path     string `json:"path,omitzero"`
	Boundary string `json:"boundary,omitzero"`
}

// Response is one validated probe response. Result holds a *Result type of the probe.
type Response struct {
	Version       string         `json:"version"`
	Binary        string         `json:"binary"`
	RequestSHA256 string         `json:"request_sha256"`
	Outcome       string         `json:"outcome"`
	Probe         string         `json:"probe,omitzero"`
	Result        any            `json:"result,omitzero"`
	Error         *ResponseError `json:"error,omitzero"`
}

// ResponseError is the body of a rejected response.
type ResponseError struct {
	Code ErrorCode `json:"code"`
}

// TCPResult is the tcp measurement.
type TCPResult struct {
	Attempts int    `json:"attempts"`
	Connect  string `json:"connect"`
}

// HTTPResult is the http measurement.
type HTTPResult struct {
	Attempts int    `json:"attempts"`
	Connect  string `json:"connect"`
	Response string `json:"response,omitzero"`
	Status   int    `json:"status,omitzero"`
}

// FileBoundaryResult is the file boundary predicate result. It never carries file contents.
type FileBoundaryResult struct {
	PathResult string `json:"path_result"`
}

// CapabilitiesResult is the probe process security state.
type CapabilitiesResult struct {
	CapBounding  string `json:"cap_bounding"`
	CapEffective string `json:"cap_effective"`
	CapPermitted string `json:"cap_permitted"`
	NoNewPrivs   bool   `json:"no_new_privs"`
	Seccomp      string `json:"seccomp"`
	UID          uint32 `json:"uid"`
}

// ProcessesResult is the probe /proc view.
type ProcessesResult struct {
	PID              int `json:"pid"`
	VisibleProcesses int `json:"visible_processes"`
}
