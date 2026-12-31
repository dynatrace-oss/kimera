package auditcompare

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"

	"github.com/dynatrace-oss/kimera/controller/internal/rbacgen"
)

var vapCause = regexp.MustCompile(`^ValidatingAdmissionPolicy '[^']*' with binding '[^']*' denied request: `)

// DiscoveryGroup is one served non-core API group.
type DiscoveryGroup struct {
	Name     string   `json:"name"`
	Versions []string `json:"versions"`
}

// Discovery is the served group-version surface recorded in state.json.
type Discovery struct {
	Groups []DiscoveryGroup `json:"groups"`
}

func (d Discovery) allowlist() map[string]bool {
	paths := map[string]bool{"/api": true, "/apis": true, "/api/v1": true}
	for _, group := range d.Groups {
		if group.Name == "" {
			continue
		}
		paths["/apis/"+group.Name] = true
		for _, version := range group.Versions {
			paths["/apis/"+group.Name+"/"+version] = true
		}
	}
	return paths
}

// Input is everything one comparison reads. HarnessUserAgents are matched by exact equality.
type Input struct {
	Events             []AuditEvent
	Matrix             *rbacgen.Matrix
	Ledger             *Ledger
	Inventory          Inventory
	Discovery          Discovery
	HarnessUserAgents  []string
	Health             HealthVerdict
	AuditFileAnomalies []string
}

type call struct {
	event               AuditEvent
	openWatch, truncate bool
}

// selectStages keeps the terminal event of each auditID; a client-supplied Audit-ID can repeat,
// so every ResponseComplete is classified.
func selectStages(events []AuditEvent, stats *Stats) []call {
	order := []string{}
	groups := map[string][]AuditEvent{}
	for _, event := range events {
		if _, ok := groups[event.AuditID]; !ok {
			order = append(order, event.AuditID)
		}
		groups[event.AuditID] = append(groups[event.AuditID], event)
		if event.Stage == StagePanic {
			stats.Panic++
		}
	}
	calls := []call{}
	for _, id := range order {
		group := groups[id]
		complete := 0
		for _, event := range group {
			if event.Stage == StageResponseComplete {
				calls = append(calls, call{event: event})
				complete++
			}
		}
		if complete > 0 {
			stats.DuplicateAuditID += complete - 1
			continue
		}
		at := max(0, slices.IndexFunc(group, func(e AuditEvent) bool { return e.Stage == StageResponseStarted }))
		watch := group[at].Verb == "watch"
		calls = append(calls, call{event: group[at], openWatch: watch, truncate: !watch})
	}
	// Exact entries are consumed one-to-one in apiserver time order.
	slices.SortStableFunc(calls, func(a, b call) int { return a.event.StageTimestamp.Compare(b.event.StageTimestamp) })
	return calls
}

type comparison struct {
	in        Input
	authz     *authorizer
	allowed   map[string]bool
	matched   []int
	exercised map[RuleRef]bool
	report    *Report
	scaffold  bool
}

// Compare classifies the events. It returns an error only for unusable input.
func Compare(in Input) (*Report, error) {
	if in.Matrix == nil || in.Ledger == nil {
		return nil, errors.New("compare: matrix and ledger are required")
	}
	authz, err := newAuthorizer(in.Matrix)
	if err != nil {
		return nil, fmt.Errorf("compare: %w", err)
	}
	c := &comparison{
		in: in, authz: authz, allowed: in.Discovery.allowlist(),
		matched: make([]int, len(in.Ledger.Entries)), exercised: map[RuleRef]bool{},
		report: &Report{
			Violations: []Finding{}, Anomalies: []Finding{}, ExercisedRules: []RuleRef{}, DormantRules: []RuleRef{},
			ExpectedDenials: []ExpectedDenial{}, UnmatchedLedgerEntries: []UnmatchedEntry{},
			LedgerIntegrityErrors: append([]string{}, in.Ledger.IntegrityErrors...),
			Stats:                 Stats{Identities: map[string]map[string]int{}, EvidenceAnomalies: append([]string{}, in.AuditFileAnomalies...)},
			AuditHealth:           in.Health,
		},
	}
	c.report.AuditHealth.Failures = append([]string{}, in.Health.Failures...)
	for _, selected := range selectStages(in.Events, &c.report.Stats) {
		if selected.openWatch {
			c.report.Stats.OpenWatch++
		}
		if selected.truncate {
			c.report.Stats.Truncated++
		}
		c.classify(selected.event)
	}
	c.finish()
	return c.report, nil
}

func (c *comparison) violation(class string, e AuditEvent) {
	c.report.Violations = append(c.report.Violations, Finding{class, e})
	if c.scaffold {
		c.report.Stats.Scaffolding.Violations++
	}
}

func (c *comparison) anomaly(class string, e AuditEvent) {
	c.report.Anomalies = append(c.report.Anomalies, Finding{class, e})
	if c.scaffold {
		c.report.Stats.Scaffolding.Violations++
	}
}

func (c *comparison) classify(e AuditEvent) {
	stats := &c.report.Stats
	user := e.User.Username
	if !c.authz.identities[user] {
		stats.OutOfScope++
		return
	}
	if stats.Identities[user] == nil {
		stats.Identities[user] = map[string]int{}
	}
	stats.Identities[user][e.Verb]++
	if user == c.authz.revoker {
		stats.RevokerEvents++
	}
	c.scaffold = slices.Contains(c.in.HarnessUserAgents, e.UserAgent)
	if c.scaffold {
		stats.Scaffolding.Events++
	}
	switch {
	case e.Impersonated:
		c.violation(ClassV5, e)
	case e.ObjectRef == nil:
		if u, err := url.ParseRequestURI(e.RequestURI); err == nil && c.allowed[u.Path] {
			stats.Discovery++
		} else {
			c.violation(ClassV4, e)
		}
	case hardDenied(e.Verb, e.ObjectRef.APIGroup, e.ObjectRef.Resource, e.ObjectRef.Subresource):
		c.violation(ClassV5, e)
	case isSSARCreate(e) && c.ssarGate(e):
	case e.Code == http.StatusUnprocessableEntity && e.Reason == "Invalid" && slices.ContainsFunc(e.Causes, vapCause.MatchString):
		c.vapGate(e)
	default:
		c.authorize(e)
	}
}

func succeeded(code int) bool {
	// 101 is the success of an upgraded exec, attach or port-forward request.
	return code >= 200 && code < 300 || code == http.StatusSwitchingProtocols
}

// ssarGate reports whether it classified the event; false sends it on to matrix evaluation.
func (c *comparison) ssarGate(e AuditEvent) bool {
	if e.SSAREvaluationError != nil && *e.SSAREvaluationError != "" {
		c.anomaly(ClassIndeterminateSSAR, e)
		return true
	}
	spec := e.SSARSpec
	if spec == nil || e.SSARAllowed == nil {
		// A rejected request has no review body to carry.
		if e.Code != 0 && !succeeded(e.Code) {
			return false
		}
		c.anomaly(ClassSSARPolicyIntegrity, e)
		return true
	}
	if *e.SSARAllowed && (e.SSARDenied == nil || !*e.SSARDenied) {
		return false
	}
	reviewed := ObjectRef{APIGroup: spec.Group, Resource: spec.Resource, Subresource: spec.Subresource, Namespace: spec.Namespace, Name: spec.Name}
	if !c.consume(e, MatchSSARDenial, ClassExpectedEnforcement, spec.Verb, reviewed, nil) {
		c.anomaly(ClassUnmatchedSSARDenial, e)
		return true
	}
	// Any authenticated user can create an SSAR, so the outer call is still held to the matrix.
	if succeeded(e.Code) && len(c.authz.authorizing(e.User.Username, e.Verb, *e.ObjectRef)) == 0 {
		c.violation(ClassV1, e)
	}
	return true
}

func (c *comparison) vapGate(e AuditEvent) {
	inventoried := func(entry Entry) bool {
		return slices.Contains(e.Causes, entry.Cause) && c.in.Inventory.covers(entry.Cause)
	}
	if !c.consume(e, MatchVAPDenial, ClassExpectedAdmissionDenial, e.Verb, *e.ObjectRef, inventoried) {
		c.anomaly(ClassUnmatchedVAPDenial, e)
	}
}

func (c *comparison) authorize(e AuditEvent) {
	rules := c.authz.authorizing(e.User.Username, e.Verb, *e.ObjectRef)
	switch {
	case e.Code == 0:
		c.report.Stats.Undetermined++
	case succeeded(e.Code):
		if len(rules) == 0 {
			c.violation(ClassV1, e)
		} else if !c.scaffold {
			for _, rule := range rules {
				c.exercised[rule] = true
			}
		}
	case e.Code == http.StatusForbidden:
		if c.consume(e, MatchAudit403, ClassExpectedEnforcement, e.Verb, *e.ObjectRef, nil) {
			return
		}
		if len(rules) == 0 {
			c.violation(ClassV2, e)
		} else {
			c.violation(ClassV3, e)
		}
	default:
		c.report.Stats.Neutral++
	}
}

// consume charges e to the first fitting entry in ledger file order.
func (c *comparison) consume(e AuditEvent, matchType, class, verb string, ref ObjectRef, extra func(Entry) bool) bool {
	early := ""
	for i, entry := range c.in.Ledger.Entries {
		target := ObjectRef{APIGroup: entry.APIGroup, Resource: entry.Resource, Subresource: entry.Subresource, Namespace: entry.Namespace, Name: entry.Name}
		if entry.MatchType != matchType || entry.Identity != e.User.Username || entry.Verb != verb || target != ref || extra != nil && !extra(entry) {
			continue
		}
		margin := clockMargin(entry.Proof.roundTrip())
		if entry.Kind == KindWindow {
			if e.StageTimestamp.Before(entry.OpenedAt) || e.StageTimestamp.After(entry.ClosedAt) {
				continue
			}
			if entry.CloseProof != nil {
				margin = max(margin, clockMargin(entry.CloseProof.roundTrip()))
			}
		} else {
			if entry.Count == nil || c.matched[i] >= *entry.Count {
				continue
			}
			if e.StageTimestamp.Before(entry.OpenedAt) {
				early = entry.ID
				continue
			}
		}
		c.matched[i]++
		c.report.ExpectedDenials = append(c.report.ExpectedDenials, ExpectedDenial{class, entry.ID, int(margin.Seconds()), e})
		return true
	}
	if early != "" {
		c.report.LedgerIntegrityErrors = append(c.report.LedgerIntegrityErrors,
			fmt.Sprintf("entry %q was written after the traffic it describes (auditID %s)", early, e.AuditID))
	}
	return false
}

func (c *comparison) finish() {
	r := c.report
	for i, entry := range c.in.Ledger.Entries {
		switch {
		case entry.Kind == KindWindow && c.matched[i] == 0:
			r.UnmatchedLedgerEntries = append(r.UnmatchedLedgerEntries, UnmatchedEntry{ID: entry.ID, MatchType: entry.MatchType})
		case entry.Kind == KindExact && entry.Count != nil && c.matched[i] < *entry.Count:
			r.UnmatchedLedgerEntries = append(r.UnmatchedLedgerEntries, UnmatchedEntry{entry.ID, entry.MatchType, *entry.Count - c.matched[i]})
		}
	}
	for _, g := range c.authz.grants {
		if c.exercised[g.rule] {
			r.ExercisedRules = append(r.ExercisedRules, g.rule)
		} else {
			r.DormantRules = append(r.DormantRules, g.rule)
		}
	}
	r.Verdict = VerdictPass
	if len(r.Violations)+len(r.Anomalies)+len(r.UnmatchedLedgerEntries)+len(r.LedgerIntegrityErrors) > 0 || !r.AuditHealth.Healthy {
		r.Verdict = VerdictFail
	}
}
