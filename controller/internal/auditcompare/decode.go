package auditcompare

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	auditAPIVersion = "audit.k8s.io/v1"
	ssarGroup       = "authorization.k8s.io"
	ssarResource    = "selfsubjectaccessreviews"
)

type wireEvent struct {
	APIVersion       string          `json:"apiVersion"`
	Kind             string          `json:"kind"`
	AuditID          string          `json:"auditID"`
	Stage            string          `json:"stage"`
	RequestURI       string          `json:"requestURI"`
	Verb             string          `json:"verb"`
	User             Username        `json:"user"`
	ImpersonatedUser json.RawMessage `json:"impersonatedUser"`
	UserAgent        string          `json:"userAgent"`
	ObjectRef        *ObjectRef      `json:"objectRef"`
	ResponseStatus   struct {
		Code    int    `json:"code"`
		Reason  string `json:"reason"`
		Message string `json:"message"`
		Details struct {
			Causes []struct {
				Message string `json:"message"`
			} `json:"causes"`
		} `json:"details"`
	} `json:"responseStatus"`
	RequestObject            json.RawMessage `json:"requestObject"`
	ResponseObject           json.RawMessage `json:"responseObject"`
	RequestReceivedTimestamp time.Time       `json:"requestReceivedTimestamp"`
	StageTimestamp           time.Time       `json:"stageTimestamp"`
}

// DecodeEvents reads audit.k8s.io/v1 JSON lines; any undecodable line fails the whole read.
func DecodeEvents(r io.Reader) ([]AuditEvent, error) {
	reader := bufio.NewReader(r)
	events := []AuditEvent{}
	for line := 1; ; line++ {
		data, readErr := reader.ReadBytes('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil, fmt.Errorf("read audit line %d: %w", line, readErr)
		}
		if len(data) > 0 {
			event, err := decodeEvent(bytes.TrimSuffix(data, []byte("\n")))
			if err != nil {
				return nil, fmt.Errorf("audit line %d: %w", line, err)
			}
			events = append(events, event)
		}
		if readErr != nil {
			return events, nil
		}
	}
}

func decodeEvent(data []byte) (AuditEvent, error) {
	var w wireEvent
	if err := json.Unmarshal(data, &w); err != nil {
		return AuditEvent{}, fmt.Errorf("decode event: %w", err)
	}
	switch {
	case w.APIVersion != auditAPIVersion || w.Kind != "Event":
		return AuditEvent{}, fmt.Errorf("not an %s Event: %q %q", auditAPIVersion, w.APIVersion, w.Kind)
	case w.Stage != StageResponseStarted && w.Stage != StageResponseComplete && w.Stage != StagePanic:
		return AuditEvent{}, fmt.Errorf("stage %q outside the capture policy", w.Stage)
	case w.AuditID == "" || w.StageTimestamp.IsZero():
		return AuditEvent{}, errors.New("auditID or stageTimestamp missing")
	}
	event := AuditEvent{
		AuditID: w.AuditID, Stage: w.Stage, Verb: w.Verb, RequestURI: w.RequestURI, User: w.User,
		Impersonated: len(w.ImpersonatedUser) > 0 && string(w.ImpersonatedUser) != "null",
		UserAgent:    w.UserAgent, ObjectRef: w.ObjectRef,
		Code: w.ResponseStatus.Code, Reason: w.ResponseStatus.Reason, Message: w.ResponseStatus.Message,
		StageTimestamp: w.StageTimestamp, RequestReceivedTimestamp: w.RequestReceivedTimestamp,
	}
	for _, cause := range w.ResponseStatus.Details.Causes {
		event.Causes = append(event.Causes, cause.Message)
	}
	if isSSARCreate(event) {
		decodeSSAR(&event, w.RequestObject, w.ResponseObject)
	}
	return event, nil
}

func isSSARCreate(e AuditEvent) bool {
	ref := e.ObjectRef
	return e.Verb == "create" && ref != nil && ref.APIGroup == ssarGroup && ref.Resource == ssarResource && ref.Subresource == ""
}

// decodeSSAR leaves a field nil when its body is absent or has another shape; the gate fails closed on nil.
func decodeSSAR(event *AuditEvent, request, response json.RawMessage) {
	var spec struct {
		Spec struct {
			ResourceAttributes *ResourceAttributes `json:"resourceAttributes"`
		} `json:"spec"`
	}
	if json.Unmarshal(request, &spec) == nil {
		event.SSARSpec = spec.Spec.ResourceAttributes
	}
	var body struct {
		Status struct {
			Allowed         *bool   `json:"allowed"`
			Denied          *bool   `json:"denied"`
			EvaluationError *string `json:"evaluationError"`
		} `json:"status"`
	}
	if json.Unmarshal(response, &body) == nil {
		event.SSARAllowed, event.SSARDenied, event.SSAREvaluationError = body.Status.Allowed, body.Status.Denied, body.Status.EvaluationError
	}
}
