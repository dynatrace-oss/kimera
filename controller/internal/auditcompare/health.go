package auditcompare

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

const (
	auditErrorMetric = "apiserver_audit_error_total"
	auditEventMetric = "apiserver_audit_event_total"
	auditPluginError = "Error in audit plugin"
)

var (
	sampleLine = regexp.MustCompile(`^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{(?:\s*[a-zA-Z_]\w*\s*=\s*"(?:\\.|[^"\\])*"\s*,?)*\s*\})?\s+(\S+)(?:\s+-?\d+)?\s*$`)
	labelPair  = regexp.MustCompile(`([a-zA-Z_]\w*)\s*=\s*"((?:\\.|[^"\\])*)"`)
)

// APIServerIdentity pins the kube-apiserver static pod instance.
type APIServerIdentity struct {
	PodUID       string `json:"podUID"`
	ContainerID  string `json:"containerID"`
	RestartCount int32  `json:"restartCount"`
}

// AuditCounters are the audit series of one apiserver metrics scrape.
type AuditCounters struct {
	Errors      float64 `json:"errors"` // apiserver_audit_error_total{plugin="log"}
	Events      float64 `json:"events"`
	EventsFound bool    `json:"eventsFound"`
}

// HealthInput is the evidence of the audit-backend health gate; a nil slice is missing evidence.
type HealthInput struct {
	BaselineMetrics, FinalMetrics, APIServerLog []byte
	Before, After                               APIServerIdentity
}

// HealthVerdict is the gate result; the zero value is unhealthy.
type HealthVerdict struct {
	Healthy  bool              `json:"healthy"`
	Failures []string          `json:"failures"`
	Baseline AuditCounters     `json:"baseline"`
	Final    AuditCounters     `json:"final"`
	Before   APIServerIdentity `json:"before"`
	After    APIServerIdentity `json:"after"`
}

// ParseAuditMetrics parses Prometheus text; an absent error series counts as zero.
func ParseAuditMetrics(text []byte) (AuditCounters, error) {
	counters := AuditCounters{}
	samples := 0
	for number, line := range strings.Split(string(text), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		match := sampleLine.FindStringSubmatch(line)
		if match == nil {
			return AuditCounters{}, fmt.Errorf("metrics line %d is not a sample", number+1)
		}
		value, err := strconv.ParseFloat(match[3], 64)
		if err != nil {
			return AuditCounters{}, fmt.Errorf("metrics line %d: %w", number+1, err)
		}
		samples++
		isError := match[1] == auditErrorMetric && hasLabel(match[2], "plugin", "log")
		if !isError && match[1] != auditEventMetric {
			continue
		}
		if math.IsNaN(value) || math.IsInf(value, 0) {
			return AuditCounters{}, fmt.Errorf("metrics line %d: non-finite audit counter", number+1)
		}
		if isError {
			counters.Errors += value
		} else {
			counters.Events += value
			counters.EventsFound = true
		}
	}
	if samples == 0 {
		return AuditCounters{}, errors.New("metrics scrape has no sample")
	}
	return counters, nil
}

func hasLabel(labels, name, value string) bool {
	for _, pair := range labelPair.FindAllStringSubmatch(labels, -1) {
		if pair[1] == name && pair[2] == value {
			return true
		}
	}
	return false
}

// EvaluateHealth applies the final audit-backend health gate.
func EvaluateHealth(in HealthInput) HealthVerdict {
	verdict := HealthVerdict{Failures: []string{}}
	fail := func(format string, args ...any) {
		verdict.Failures = append(verdict.Failures, fmt.Sprintf(format, args...))
	}
	baseline, baselineErr := ParseAuditMetrics(in.BaselineMetrics)
	if baselineErr != nil {
		fail("baseline metrics: %v", baselineErr)
	}
	final, finalErr := ParseAuditMetrics(in.FinalMetrics)
	if finalErr != nil {
		fail("final metrics: %v", finalErr)
	}
	verdict.Baseline, verdict.Final, verdict.Before, verdict.After = baseline, final, in.Before, in.After
	if baselineErr == nil && finalErr == nil {
		if baseline.Errors != 0 {
			fail("baseline %s is %g", auditErrorMetric, baseline.Errors)
		}
		if delta := final.Errors - baseline.Errors; delta != 0 {
			fail("%s delta is %g", auditErrorMetric, delta)
		}
		switch {
		case !baseline.EventsFound || !final.EventsFound:
			fail("%s absent", auditEventMetric)
		case final.Events <= baseline.Events:
			fail("%s did not increase: %g to %g", auditEventMetric, baseline.Events, final.Events)
		}
	}
	if in.Before.PodUID == "" || in.Before.ContainerID == "" || in.Before != in.After {
		fail("apiserver identity missing or changed: %+v to %+v", in.Before, in.After)
	}
	if in.APIServerLog == nil {
		fail("apiserver log missing")
	} else if count := bytes.Count(in.APIServerLog, []byte(auditPluginError)); count > 0 {
		fail("apiserver log has %d %q lines", count, auditPluginError)
	}
	verdict.Healthy = len(verdict.Failures) == 0
	return verdict
}
