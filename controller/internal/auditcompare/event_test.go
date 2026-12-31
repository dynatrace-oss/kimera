package auditcompare

import (
	"strings"
	"testing"
)

func TestDecodeEvents(t *testing.T) {
	const ssarLine = `{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"RequestResponse","auditID":"a","stage":"ResponseComplete","requestURI":"/apis/authorization.k8s.io/v1/selfsubjectaccessreviews","verb":"create","user":{"username":"u","groups":["g"]},"impersonatedUser":{"username":"v"},"userAgent":"ua","objectRef":{"resource":"selfsubjectaccessreviews","apiGroup":"authorization.k8s.io","apiVersion":"v1"},"responseStatus":{"metadata":{},"code":201},"requestObject":{"spec":{"resourceAttributes":{"namespace":"unguard","verb":"get","resource":"pods","subresource":"log"}}},"responseObject":{"status":{"allowed":false,"evaluationError":""}},"requestReceivedTimestamp":"2026-03-01T12:00:00.000001Z","stageTimestamp":"2026-03-01T12:00:00.000002Z"}`
	const statusLine = `{"apiVersion":"audit.k8s.io/v1","kind":"Event","auditID":"b","stage":"ResponseComplete","verb":"delete","requestURI":"/x","user":{"username":"u"},"objectRef":{"resource":"jobs"},"responseStatus":{"status":"Failure","code":422,"reason":"Invalid","message":"m","details":{"causes":[{"message":"one"},{"message":"two"}]}},"stageTimestamp":"2026-03-01T12:00:00Z","requestReceivedTimestamp":"2026-03-01T12:00:00Z"}`
	const nonResource = `{"apiVersion":"audit.k8s.io/v1","kind":"Event","auditID":"c","stage":"ResponseStarted","verb":"get","requestURI":"/api","user":{"username":"u"},"stageTimestamp":"2026-03-01T12:00:00Z","requestReceivedTimestamp":"2026-03-01T12:00:00Z"}`
	events, err := DecodeEvents(strings.NewReader(ssarLine + "\n" + statusLine + "\n" + nonResource + "\n"))
	if err != nil || len(events) != 3 {
		t.Fatalf("decode: %d %v", len(events), err)
	}
	s := events[0]
	if !s.Impersonated || s.Code != 201 || s.ObjectRef.Name != "" || s.ObjectRef.APIGroup != "authorization.k8s.io" || len(s.User.Groups) != 1 ||
		s.SSARSpec == nil || s.SSARSpec.Subresource != "log" || s.SSARAllowed == nil || *s.SSARAllowed || s.SSARDenied != nil ||
		s.SSAREvaluationError == nil || s.StageTimestamp.Sub(s.RequestReceivedTimestamp) != 1000 {
		t.Errorf("ssar = %+v", s)
	}
	j := events[1]
	if j.Code != 422 || j.Reason != "Invalid" || j.Message != "m" || strings.Join(j.Causes, ",") != "one,two" || j.SSARSpec != nil || j.SSARAllowed != nil {
		t.Errorf("status = %+v", j)
	}
	if events[2].ObjectRef != nil || events[2].Code != 0 {
		t.Errorf("non-resource = %+v", events[2])
	}
	for label, text := range map[string]string{
		"garbage":       "x\n",
		"partial":       statusLine[:20],
		"wrong version": strings.Replace(statusLine, "audit.k8s.io/v1", "audit.k8s.io/v1beta1", 1),
		"stage":         strings.Replace(statusLine, "ResponseComplete", "RequestReceived", 1),
		"no auditID":    strings.Replace(statusLine, `"auditID":"b",`, "", 1),
		"no timestamp":  strings.Replace(statusLine, `"stageTimestamp":"2026-03-01T12:00:00Z",`, "", 1),
	} {
		if _, err := DecodeEvents(strings.NewReader(text)); err == nil {
			t.Errorf("%s: accepted", label)
		}
	}
}
