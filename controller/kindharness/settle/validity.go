package settle

import (
	"fmt"
	"slices"

	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
	"github.com/dynatrace-oss/kimera/controller/kindharness/writeinventory"
)

const minSuccesses = 3

// Observation is one probe-attributed audit event with its first-seen time.
type Observation struct {
	FirstSeen int64                   `json:"firstSeenMonoNanos"`
	Event     auditcompare.AuditEvent `json:"event"`
}

// ShapeCoverage is the per-trial record of one write shape.
type ShapeCoverage struct {
	Assigned        bool            `json:"assigned"`
	OpenAtT0        map[string]bool `json:"bracketOpenAtT0"`
	Unclosed        int             `json:"unclosedAtEOF"`
	PreT0Success    int             `json:"preT0Successes"`
	PostDeathEvents int             `json:"postDeathEvents"`
}

// TrialEvidence is the input of the trial validity rules.
type TrialEvidence struct {
	Plan     Plan
	Assigned []string
	Minor    string
	T0       int64
	Journal  Journal
	Queries  map[string]Query
	Events   []Observation
}

// Judgement is the protocol verdict and measurement of one trial.
type Judgement struct {
	Reasons      []string                  `json:"protocolInvalidReasons"`
	Coverage     map[string]*ShapeCoverage `json:"shapeCoverage"`
	Delays       map[string][]int64        `json:"postT0FirstSeenDelayNanos"`
	WatchesEnded bool                      `json:"watchCompletionsVisible"`
	HTTPStatuses map[int64]int             `json:"httpStatusDistribution"`
}

// Judge applies the trial validity rules; lateness never invalidates.
func Judge(in TrialEvidence) Judgement {
	out := Judgement{Reasons: []string{}, Coverage: map[string]*ShapeCoverage{}, Delays: map[string][]int64{}, HTTPStatuses: map[int64]int{}, WatchesEnded: true}
	fail := func(format string, args ...any) { out.Reasons = append(out.Reasons, fmt.Sprintf(format, args...)) }
	declared := in.Plan.Declarations()
	for _, shape := range in.Plan.Shapes {
		out.Coverage[shape] = &ShapeCoverage{Assigned: slices.Contains(in.Assigned, shape), OpenAtT0: map[string]bool{}}
	}
	if err := in.Journal.CheckQueries(in.Queries, declared); err != nil {
		fail("%v", err)
	}
	successes, open := map[string]int{}, map[string]bool{}
	for _, op := range in.Journal.Ops {
		worker := op.Start.WorkerID
		if op.SucceededBefore(in.T0) {
			successes[worker]++
		}
		open[worker] = open[worker] || op.OpenAt(in.T0)
		if coverage := out.Coverage[op.Start.ShapeID]; coverage != nil && op.Result == nil {
			coverage.Unclosed++
		}
		if r := op.Result; r != nil {
			out.HTTPStatuses[r.HTTPStatus]++
			switch {
			case r.HTTPStatus == 401 || r.HTTPStatus == 403:
				fail("%s: HTTP %d", worker, r.HTTPStatus)
			case r.OutcomeClass != "success" && r.MonoNanos < in.T0:
				fail("%s: %s status %d before t0", worker, r.OutcomeClass, r.HTTPStatus)
			}
		}
	}
	for _, worker := range in.Plan.Workers {
		switch worker.Role {
		case RolePrimary, RoleRead:
			if successes[worker.ID] < minSuccesses {
				fail("%s: %d successes before t0", worker.ID, successes[worker.ID])
			}
		case RoleWatch:
			if err := in.Journal.WatchValid(worker.ID, in.Minor, in.T0, in.Queries); err != nil {
				fail("%v", err)
			}
			if !watchCompleted(in, worker.ID) {
				out.WatchesEnded = false
			}
		}
		if worker.Role != RolePrimary {
			continue
		}
		coverage := out.Coverage[worker.Shape]
		coverage.OpenAtT0[worker.Instance] = open[worker.ID]
		coverage.PreT0Success += successes[worker.ID]
		if coverage.Assigned && !open[worker.ID] {
			fail("%s: assigned instance not bracket-open at t0", worker.ID)
		}
	}
	for _, observed := range in.Events {
		if code := observed.Event.Code; code == 401 || code == 403 {
			fail("audit %s: HTTP %d", observed.Event.AuditID, code)
		}
		if observed.FirstSeen <= in.T0 {
			continue
		}
		group, shape := classify(in.Plan, observed.Event)
		out.Delays[group] = append(out.Delays[group], observed.FirstSeen-in.T0)
		if coverage := out.Coverage[shape]; coverage != nil {
			coverage.PostDeathEvents++
		}
	}
	return out
}

// watchCompleted finds the completion event of every watch open at t0.
func watchCompleted(in TrialEvidence, worker string) bool {
	for _, watch := range in.Journal.Watches {
		if watch.Start.WorkerID != worker || !watch.OpenAt(in.T0) {
			continue
		}
		query, ok := in.Queries[watch.Start.WatchAttemptID]
		uri := query.Path + "?" + query.Raw
		if !ok || !slices.ContainsFunc(in.Events, func(o Observation) bool {
			return o.Event.Verb == "watch" && o.Event.Stage == auditcompare.StageResponseComplete && o.Event.RequestURI == uri
		}) {
			return false
		}
	}
	return true
}

// classify groups an audit event by write shape and instance, read shape or watch scope.
func classify(plan Plan, event auditcompare.AuditEvent) (group, shape string) {
	ref := event.ObjectRef
	if ref == nil {
		return "other " + event.Verb, ""
	}
	if event.Verb == "watch" {
		return "watch " + ref.Resource + "/" + ref.Namespace, ""
	}
	for _, worker := range plan.Workers {
		switch worker.Role {
		case RolePrimary:
			e := worker.Entry
			if e.Verb == event.Verb && e.APIGroup == ref.APIGroup && e.Resource == ref.Resource && e.Subresource == ref.Subresource &&
				(worker.Instance == clusterInstance || worker.Instance == ref.Namespace) {
				return worker.Shape + "/" + worker.Instance, worker.Shape
			}
		case RoleRead:
			if worker.Verb == event.Verb && slices.ContainsFunc(worker.Reads, func(t writeinventory.SupplementalReadTarget) bool { return t.Resource == ref.Resource }) {
				return worker.Shape, ""
			}
		}
	}
	return "other " + event.Verb + " " + ref.Resource, ""
}
