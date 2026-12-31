package probeproto

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

const testOperationID = "0123abcd-0123-4123-8123-0123456789ab"

func tcpRequest() Request {
	return Request{
		Version:          Version,
		Probe:            ProbeTCP,
		OperationID:      testOperationID,
		InvocationDigest: strings.Repeat("a", 64),
		DeadlineMS:       DeadlineMS,
		Params:           Params{Host: "db.example", Port: 5432},
	}
}

// completedJSON builds a completed response with sorted member names (canonical form).
func completedJSON(binary, probe, result, digest string) []byte {
	return []byte(`{"binary":"` + binary + `","outcome":"completed","probe":"` + probe +
		`","request_sha256":"` + digest + `","result":` + result + `,"version":"` + Version + `"}`)
}

func digestOf(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func TestEncodeRequestCanonical(t *testing.T) {
	req := tcpRequest()
	want := `{"deadline_ms":10000,"invocation_digest":"` + req.InvocationDigest +
		`","operation_id":"` + testOperationID + `","params":{"host":"db.example","port":5432},"probe":"tcp","version":"kimera-probe/v1"}`
	got, err := EncodeRequest(req)
	if err != nil {
		t.Fatalf("EncodeRequest: %v", err)
	}
	if string(got) != want {
		t.Fatalf("canonical bytes:\n got %s\nwant %s", got, want)
	}
	if len(got) > MaxRequestBytes {
		t.Fatalf("request of %d bytes exceeds %d", len(got), MaxRequestBytes)
	}
	decoded, err := decodeRequest(got)
	if err != nil || decoded != req {
		t.Fatalf("round trip: got %+v, err %v; want %+v", decoded, err, req)
	}
}

func TestEncodeRequestRejectsUnknownProbe(t *testing.T) {
	req := tcpRequest()
	req.Probe = "exec"
	if raw, err := EncodeRequest(req); err == nil || raw != nil {
		t.Fatalf("unknown probe accepted: raw %q, err %v", raw, err)
	}
	bad := tcpRequest()
	bad.Params.Host = "Bad Host"
	if raw, err := EncodeRequest(bad); err == nil || raw != nil {
		t.Fatalf("invalid host accepted: raw %q, err %v", raw, err)
	}
}

func TestDecodeResponseBindsRequestSHA256(t *testing.T) {
	request, err := EncodeRequest(tcpRequest())
	if err != nil {
		t.Fatalf("EncodeRequest: %v", err)
	}
	result := `{"attempts":1,"connect":"connected"}`
	bound := completedJSON(BinaryConnectivity, ProbeTCP, result, digestOf(request))
	got, err := DecodeResponse(bound, request)
	if err != nil {
		t.Fatalf("bound response rejected: %v", err)
	}
	if tcp, ok := got.Result.(*TCPResult); !ok || tcp.Connect != "connected" {
		t.Fatalf("result: got %#v, want connected TCPResult", got.Result)
	}
	other := []byte("another request")
	wrong := completedJSON(BinaryConnectivity, ProbeTCP, result, digestOf(other))
	if _, err := DecodeResponse(wrong, request); err == nil {
		t.Fatal("response bound to a different request accepted")
	}
}

func TestDecodeResponseRejectsOversizeAndNoncanonical(t *testing.T) {
	request, err := EncodeRequest(tcpRequest())
	if err != nil {
		t.Fatalf("EncodeRequest: %v", err)
	}
	canonical := completedJSON(BinaryConnectivity, ProbeTCP, `{"attempts":1,"connect":"connected"}`, digestOf(request))
	if _, err := DecodeResponse(canonical, request); err != nil {
		t.Fatalf("canonical control rejected: %v", err)
	}
	oversize := []byte(strings.Repeat(" ", MaxResponseBytes) + string(canonical))
	if _, err := DecodeResponse(oversize, request); err == nil {
		t.Fatal("oversize response accepted")
	}
	noncanonical := []byte(strings.Replace(string(canonical), ":", ": ", 1))
	if _, err := DecodeResponse(noncanonical, request); err == nil {
		t.Fatal("valid but noncanonical response accepted")
	}
}

func TestDecodeResponseRejectsResultMismatchingProbe(t *testing.T) {
	request, err := EncodeRequest(tcpRequest())
	if err != nil {
		t.Fatalf("EncodeRequest: %v", err)
	}
	digest := digestOf(request)
	httpProbe := completedJSON(BinaryConnectivity, ProbeHTTP,
		`{"attempts":1,"connect":"connected","response":"received","status":200}`, digest)
	if _, err := DecodeResponse(httpProbe, request); err == nil {
		t.Fatal("http response accepted for a tcp request")
	}
	processes := completedJSON(BinaryProcesses, ProbeProcesses, `{"pid":1,"visible_processes":1}`, digest)
	if _, err := DecodeResponse(processes, request); err == nil {
		t.Fatal("processes response accepted for a tcp request")
	}
}
