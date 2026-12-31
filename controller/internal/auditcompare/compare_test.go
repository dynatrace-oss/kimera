package auditcompare

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dynatrace-oss/kimera/controller/internal/rbacgen"
)

func wantClasses(t *testing.T, label string, got []Finding, want ...string) {
	t.Helper()
	if !slices.Equal(classes(got), want) && (len(got) != 0 || len(want) != 0) {
		t.Errorf("%s: classes = %v, want %v", label, classes(got), want)
	}
}

func wantVerdict(t *testing.T, label string, r *Report, want string) {
	t.Helper()
	if r.Verdict != want {
		t.Errorf("%s: verdict = %q, want %q (violations %v anomalies %v unmatched %v integrity %v)",
			label, r.Verdict, want, classes(r.Violations), classes(r.Anomalies), r.UnmatchedLedgerEntries, r.LedgerIntegrityErrors)
	}
}

func TestAuditComparatorNegativeControl(t *testing.T) {
	cases := []struct {
		name  string
		event AuditEvent
		want  string
	}{
		{"unauthorized allowed", event(controllerSA, "delete", "apps", "deployments", "unguard", "x", 200), ClassV1},
		{"unexpected denied", event(controllerSA, "delete", "apps", "deployments", "unguard", "x", 403), ClassV2},
		{"authorized denied", event(controllerSA, "get", "apps", "deployments", "unguard", "x", 403), ClassV3},
		{"secrets list", event(controllerSA, "list", "", "secrets", "unguard", "", 403), ClassV5},
		{"runner unauthorized", event(observerSA, "create", "", "pods", "unguard", "", 201), ClassV1},
		{"zero-api runner", event("system:serviceaccount:unguard:kimera-runner-measurement", "get", "", "pods", "unguard", "x", 200), ClassV1},
		{"revoker outside matrix", event(revokerSA, "get", "validation.kimera.dev", "approvalnonces", "", "x", 200), ClassV1},
	}
	for _, tc := range cases {
		r := compare(t, &Ledger{}, tc.event)
		wantClasses(t, tc.name, r.Violations, tc.want)
		wantVerdict(t, tc.name, r, VerdictFail)
	}
}

func TestAuditComparatorHardDenialOverlay(t *testing.T) {
	sub := func(e AuditEvent, s string) AuditEvent { e.ObjectRef.Subresource = s; return e }
	impersonated := event(controllerSA, "get", "apps", "deployments", "unguard", "x", 200)
	impersonated.Impersonated = true
	impersonatedDiscovery := event(controllerSA, "get", "", "", "", "", 200)
	impersonatedDiscovery.ObjectRef, impersonatedDiscovery.RequestURI, impersonatedDiscovery.Impersonated = nil, "/api", true
	events := []AuditEvent{
		event(controllerSA, "watch", "", "secrets", "unguard", "", 200),
		event(controllerSA, "create", "rbac.authorization.k8s.io", "roles", "unguard", "", 403),
		event(controllerSA, "patch", "rbac.authorization.k8s.io", "clusterroles", "", "x", 403),
		event(controllerSA, "update", "rbac.authorization.k8s.io", "rolebindings", "unguard", "x", 403),
		event(controllerSA, "delete", "rbac.authorization.k8s.io", "clusterrolebindings", "", "x", 403),
		sub(event(controllerSA, "get", "", "serviceaccounts", "unguard", "x", 403), "token"),
		sub(event(observerSA, "create", "", "serviceaccounts", "unguard", "x", 201), "token"),
		sub(event(controllerSA, "patch", "", "nodes", "", "n", 403), "status"),
		sub(event(controllerSA, "create", "", "nodes", "", "n", 403), "proxy"),
		event(controllerSA, "create", "admissionregistration.k8s.io", "mutatingwebhookconfigurations", "", "", 403),
		event(controllerSA, "update", "admissionregistration.k8s.io", "validatingwebhookconfigurations", "", "x", 403),
		event(controllerSA, "delete", "apiextensions.k8s.io", "customresourcedefinitions", "", "x", 403),
		impersonated,
		impersonatedDiscovery,
	}
	for _, e := range events {
		r := compare(t, &Ledger{}, e)
		wantClasses(t, e.Verb+" "+e.RequestURI, r.Violations, ClassV5)
	}
}

func TestAuditComparatorScopeDiscipline(t *testing.T) {
	cases := []struct {
		name  string
		event AuditEvent
		want  []string
	}{
		{"cluster role any namespace", event(controllerSA, "get", "validation.kimera.dev", "validationrecipes", "elsewhere", "x", 200), nil},
		{"cluster role cluster scoped", event(controllerSA, "get", "", "namespaces", "kube-system", "kube-system", 200), nil},
		{"operator role in operator ns", event(controllerSA, "get", "validation.kimera.dev", "validationruns", "kimera-system", "x", 200), nil},
		{"operator role outside", event(controllerSA, "get", "validation.kimera.dev", "validationruns", "unguard", "x", 200), []string{ClassV1}},
		{"operator role all namespaces", event(controllerSA, "list", "validation.kimera.dev", "validationruns", "", "", 200), []string{ClassV1}},
		{"managed role in managed ns", event(controllerSA, "get", "apps", "deployments", "unguard", "x", 200), nil},
		{"managed role outside", event(controllerSA, "get", "apps", "deployments", "kimera-system", "x", 200), []string{ClassV1}},
		{"managed role all namespaces", event(controllerSA, "list", "apps", "deployments", "", "", 200), []string{ClassV1}},
		{"runner in managed ns", event(observerSA, "list", "", "pods", "unguard", "", 200), nil},
		{"runner other ns", event(observerSA, "list", "", "pods", "default", "", 200), []string{ClassV1}},
		{"runner cluster-wide", event(observerSA, "list", "", "pods", "", "", 200), []string{ClassV1}},
		{"subresource not implied", func() AuditEvent {
			e := event(observerSA, "get", "", "pods", "unguard", "p", 200)
			e.ObjectRef.Subresource = "log"
			return e
		}(), []string{ClassV1}},
		{"subresource exact", func() AuditEvent {
			e := event(controllerSA, "update", "validation.kimera.dev", "validationruns", "kimera-system", "x", 200)
			e.ObjectRef.Subresource = "status"
			return e
		}(), nil},
		{"wrong group", event(controllerSA, "get", "extensions", "deployments", "unguard", "x", 200), []string{ClassV1}},
	}
	for _, tc := range cases {
		r := compare(t, &Ledger{}, tc.event)
		wantClasses(t, tc.name, r.Violations, tc.want...)
	}
	outside := []AuditEvent{
		event("system:kube-controller-manager", "list", "", "secrets", "", "", 200),
		event("kubernetes-admin", "delete", "apps", "deployments", "unguard", "x", 200),
		event("system:serviceaccount:default:kimera-runner-api-observer", "list", "", "secrets", "default", "", 200),
	}
	r := compare(t, &Ledger{}, outside...)
	wantVerdict(t, "out of scope", r, VerdictPass)
	if r.Stats.OutOfScope != 3 {
		t.Errorf("outOfScope = %d, want 3", r.Stats.OutOfScope)
	}
}

func TestAuditComparatorStageDiscipline(t *testing.T) {
	started := func(e AuditEvent) AuditEvent { e.Stage = StageResponseStarted; return e }
	// ResponseComplete wins over ResponseStarted.
	s := started(event(controllerSA, "watch", "validation.kimera.dev", "validationrecipes", "", "", 200))
	c := s
	c.Stage = StageResponseComplete
	r := compare(t, &Ledger{}, s, c)
	wantVerdict(t, "pair", r, VerdictPass)
	if r.Stats.Identities[controllerSA]["watch"] != 1 || r.Stats.OpenWatch != 0 {
		t.Errorf("pair stats = %+v", r.Stats)
	}
	// Open watch is initiation evidence and still a violation when unauthorized.
	r = compare(t, &Ledger{}, started(event(controllerSA, "watch", "apps", "deployments", "unguard", "", 200)))
	wantClasses(t, "open watch", r.Violations, ClassV1)
	if r.Stats.OpenWatch != 1 || r.Stats.Truncated != 0 {
		t.Errorf("open watch stats = %+v", r.Stats)
	}
	r = compare(t, &Ledger{}, started(event(controllerSA, "watch", "apps", "deployments", "unguard", "", 0)))
	wantVerdict(t, "undetermined", r, VerdictPass)
	if r.Stats.Undetermined != 1 {
		t.Errorf("undetermined = %d", r.Stats.Undetermined)
	}
	r = compare(t, &Ledger{}, started(event(controllerSA, "get", "apps", "deployments", "unguard", "x", 200)))
	if r.Stats.Truncated != 1 || r.Stats.OpenWatch != 0 {
		t.Errorf("truncated stats = %+v", r.Stats)
	}
	p := event(controllerSA, "get", "apps", "deployments", "unguard", "x", 500)
	p.Stage = StagePanic
	r = compare(t, &Ledger{}, p)
	if r.Stats.Panic != 1 || r.Stats.Neutral != 1 {
		t.Errorf("panic stats = %+v", r.Stats)
	}
	// Two completed requests sharing an Audit-ID are both classified.
	first := event(controllerSA, "get", "apps", "deployments", "unguard", "x", 200)
	second := event(controllerSA, "delete", "apps", "deployments", "unguard", "x", 200)
	second.AuditID = first.AuditID
	r = compare(t, &Ledger{}, first, second)
	wantClasses(t, "shared auditID", r.Violations, ClassV1)
	if r.Stats.DuplicateAuditID != 1 {
		t.Errorf("duplicateAuditID = %d", r.Stats.DuplicateAuditID)
	}
}

func TestAuditComparatorNeutralOutcomesAndDiscovery(t *testing.T) {
	for _, code := range []int{400, 404, 409, 422, 500} {
		r := compare(t, &Ledger{}, event(controllerSA, "delete", "apps", "deployments", "unguard", "x", code))
		wantVerdict(t, "neutral", r, VerdictPass)
		if r.Stats.Neutral != 1 {
			t.Errorf("code %d neutral = %d", code, r.Stats.Neutral)
		}
	}
	upgraded := event(controllerSA, "create", "", "pods", "kimera-system", "p", 101)
	upgraded.ObjectRef.Subresource = "exec"
	wantClasses(t, "protocol upgrade", compare(t, &Ledger{}, upgraded).Violations, ClassV1)
	nonResource := func(uri string) AuditEvent {
		e := event(controllerSA, "get", "", "", "", "", 200)
		e.ObjectRef, e.RequestURI = nil, uri
		return e
	}
	for _, uri := range []string{"/api", "/apis?timeout=32s", "/api/v1", "/apis/apps", "/apis/apps/v1?x=/metrics"} {
		r := compare(t, &Ledger{}, nonResource(uri))
		wantVerdict(t, uri, r, VerdictPass)
		if r.Stats.Discovery != 1 {
			t.Errorf("%s discovery = %d", uri, r.Stats.Discovery)
		}
	}
	for _, uri := range []string{"/metrics", "/healthz", "/api/", "/apis/apps/v2", "/apis/batch", "/openapi/v2", "/metrics?p=/api"} {
		wantClasses(t, uri, compare(t, &Ledger{}, nonResource(uri)).Violations, ClassV4)
	}
}

func ssar(allowed bool, evaluationError *string) AuditEvent {
	e := event(controllerSA, "create", "authorization.k8s.io", "selfsubjectaccessreviews", "", "", 201)
	e.SSARSpec = &ResourceAttributes{Verb: "create", Resource: "pods", Namespace: "unguard"}
	e.SSARAllowed, e.SSAREvaluationError = &allowed, evaluationError
	return e
}

func ssarExpectation() Expectation {
	return Expectation{ID: "rbac-denial", Kind: KindExact, MatchType: MatchSSARDenial, Identity: controllerSA, Verb: "create", Resource: "pods", Namespace: "unguard", Count: one()}
}

func TestAuditComparatorSSARDenialControl(t *testing.T) {
	ledger := newLedger(t)
	ledger.append(ssarExpectation())
	r := compare(t, ledger.read(), ssar(false, nil))
	wantVerdict(t, "covered", r, VerdictPass)
	if len(r.ExpectedDenials) != 1 || r.ExpectedDenials[0].Class != ClassExpectedEnforcement || r.ExpectedDenials[0].ClockMarginSeconds != 2 {
		t.Errorf("expected denials = %+v", r.ExpectedDenials)
	}
	wantClasses(t, "uncovered", compare(t, &Ledger{}, ssar(false, nil)).Anomalies, ClassUnmatchedSSARDenial)

	denied := ssar(true, nil)
	yes := true
	denied.SSARDenied = &yes
	wantClasses(t, "denied=true", compare(t, &Ledger{}, denied).Anomalies, ClassUnmatchedSSARDenial)

	empty := ""
	r = compare(t, &Ledger{}, ssar(true, &empty))
	wantVerdict(t, "allowed", r, VerdictPass)
	if len(r.ExercisedRules) != 1 || r.ExercisedRules[0].Resource != "selfsubjectaccessreviews" {
		t.Errorf("exercised = %+v", r.ExercisedRules)
	}

	broken := "webhook unavailable"
	for _, allowed := range []bool{false, true} {
		r = compare(t, ledger.read(), ssar(allowed, &broken))
		wantClasses(t, "evaluationError", r.Anomalies, ClassIndeterminateSSAR)
		if len(r.ExpectedDenials) != 0 || len(r.UnmatchedLedgerEntries) != 1 {
			t.Errorf("evaluationError consumed an entry: %+v", r)
		}
	}

	noSpec, noStatus := ssar(true, nil), ssar(true, nil)
	noSpec.SSARSpec, noStatus.SSARAllowed = nil, nil
	for _, e := range []AuditEvent{noSpec, noStatus} {
		wantClasses(t, "missing body", compare(t, &Ledger{}, e).Anomalies, ClassSSARPolicyIntegrity)
	}
	// An RBAC-denied SSAR create never reaches the handler, so it has no bodies.
	forbidden := event(observerSA, "create", "authorization.k8s.io", "selfsubjectaccessreviews", "", "", 403)
	r = compare(t, &Ledger{}, forbidden)
	wantClasses(t, "forbidden ssar", r.Violations, ClassV2)
	wantClasses(t, "forbidden ssar", r.Anomalies)

	// A covered denial never launders an outer call the matrix does not grant.
	runner := ssar(false, nil)
	runner.User.Username = observerSA
	runnerLedger := newLedger(t)
	expectation := ssarExpectation()
	expectation.Identity = observerSA
	runnerLedger.append(expectation)
	wantClasses(t, "runner ssar", compare(t, runnerLedger.read(), runner).Violations, ClassV1)

	// Wire shape is compared without slash normalization.
	slash := ssar(false, nil)
	slash.SSARSpec.Resource = "pods/log"
	split := newLedger(t)
	expectation = ssarExpectation()
	expectation.Resource, expectation.Subresource = "pods", "log"
	split.append(expectation)
	wantClasses(t, "slash", compare(t, split.read(), slash).Anomalies, ClassUnmatchedSSARDenial)
}

const deletionMessage = "the controller may delete only run-labeled pods and jobs"

func vapEvent(verb, group, resource, namespace, name, cause string) AuditEvent {
	e := event(controllerSA, verb, group, resource, namespace, name, 422)
	e.Reason, e.Causes = "Invalid", []string{cause}
	return e
}

func vapExpectation(e AuditEvent, id string) Expectation {
	return Expectation{
		ID: id, Kind: KindExact, MatchType: MatchVAPDenial, Identity: e.User.Username, Verb: e.Verb, APIGroup: e.ObjectRef.APIGroup,
		Resource: e.ObjectRef.Resource, Namespace: e.ObjectRef.Namespace, Name: e.ObjectRef.Name, Count: one(), Cause: e.Causes[0],
	}
}

func TestAuditComparatorVAPDenialControl(t *testing.T) {
	const suffix = ".validation.kimera.dev"
	inventory := loadInventory(t)
	prefixes := map[string]string{}
	names := []string{}
	for _, entry := range inventory.Entries {
		names = append(names, entry.PolicyName+"="+entry.BindingName)
		prefixes[strings.TrimSuffix(strings.TrimPrefix(entry.PolicyName, "kimera-"), suffix)] = entry.CausePrefix()
	}
	slices.Sort(names)
	want := []string{}
	for _, n := range []string{"lock-objects", "operation-registry", "recovery-attestation", "run-deletion", "run-finalizer", "runner-admission"} {
		want = append(want, "kimera-"+n+suffix+"=kimera-"+n+suffix)
	}
	if !slices.Equal(names, want) {
		t.Fatalf("admission directory drift: %v", names)
	}
	cases := []struct{ pair, verb, group, resource, namespace, name, message string }{
		{"runner-admission", "create", "batch", "jobs", "unguard", "j", "container images must be pinned by sha256 digest"},
		{"run-deletion", "delete", "", "pods", "unguard", "p", deletionMessage},
		{"run-deletion", "delete", "batch", "jobs", "unguard", "j", deletionMessage},
		{"lock-objects", "delete", "coordination.k8s.io", "leases", "unguard", "l", "m"},
		{"run-finalizer", "update", "validation.kimera.dev", "validationruns", "kimera-system", "r", "m"},
		{"recovery-attestation", "create", "validation.kimera.dev", "targetquarantines", "", "q", "m"},
		{"recovery-attestation", "create", "validation.kimera.dev", "runrecoveryrecords", "", "rr", "m"},
		{"operation-registry", "create", "validation.kimera.dev", "validationrecipes", "", "vr", "m"},
	}
	for _, tc := range cases {
		label := tc.pair + " " + tc.resource
		e := vapEvent(tc.verb, tc.group, tc.resource, tc.namespace, tc.name, prefixes[tc.pair]+tc.message)
		ledger := newLedger(t)
		ledger.append(vapExpectation(e, "row"))
		r := compare(t, ledger.read(), e)
		wantVerdict(t, label, r, VerdictPass)
		if len(r.ExpectedDenials) != 1 || r.ExpectedDenials[0].Class != ClassExpectedAdmissionDenial {
			t.Errorf("%s: expected denials = %+v", label, r.ExpectedDenials)
		}
		wantClasses(t, label, compare(t, &Ledger{}, e).Anomalies, ClassUnmatchedVAPDenial)
	}

	foreign := vapEvent("delete", "batch", "jobs", "unguard", "j", "ValidatingAdmissionPolicy 'other' with binding 'other' denied request: m")
	cover := newLedger(t)
	if _, err := cover.writer.Append(context.Background(), vapExpectation(foreign, "x")); err == nil {
		t.Error("writer accepted an out-of-inventory cause")
	}
	line := `{"id":"x","kind":"exact","matchType":"vap-denial","identity":"` + controllerSA + `","verb":"delete","apiGroup":"batch","resource":"jobs","subresource":"","namespace":"unguard","name":"j","count":1,"cause":"` +
		foreign.Causes[0] + `","openedAt":"2026-03-01T11:59:58Z",` + proofJSON + "}\n"
	ledger, err := ParseLedger(strings.NewReader(line), inventory)
	if err != nil {
		t.Fatal(err)
	}
	r := compare(t, ledger, foreign)
	wantClasses(t, "foreign", r.Anomalies, ClassUnmatchedVAPDenial)
	if len(r.LedgerIntegrityErrors) != 1 {
		t.Errorf("integrity = %v", r.LedgerIntegrityErrors)
	}

	r = compare(t, &Ledger{}, vapEvent("delete", "batch", "jobs", "unguard", "j", "spec: Required value"))
	wantVerdict(t, "non-VAP 422", r, VerdictPass)
	if r.Stats.Neutral != 1 {
		t.Errorf("neutral = %d", r.Stats.Neutral)
	}

	forbidden := vapEvent("delete", "", "pods", "unguard", "p", prefixes["run-deletion"]+deletionMessage)
	covered := newLedger(t)
	covered.append(vapExpectation(forbidden, "row"))
	forbidden.Code = 403
	r = compare(t, covered.read(), forbidden)
	wantClasses(t, "403", r.Violations, ClassV2)
	if len(r.ExpectedDenials) != 0 || len(r.UnmatchedLedgerEntries) != 1 {
		t.Errorf("403 matched a vap entry: %+v", r)
	}
}

func observerCreate(name string) AuditEvent {
	return event(observerSA, "create", "", "pods", "unguard", name, 403)
}

func TestAuditComparatorRBACDeniedCreateControl(t *testing.T) {
	entry := Expectation{ID: "token-boundary", Kind: KindExact, MatchType: MatchAudit403, Identity: observerSA, Verb: "create", Resource: "pods", Namespace: "unguard", Count: one()}
	with := func(e Expectation) *Ledger {
		f := newLedger(t)
		f.append(e)
		return f.read()
	}
	r := compare(t, with(entry), observerCreate(""))
	wantVerdict(t, "covered", r, VerdictPass)
	if len(r.ExpectedDenials) != 1 || r.ExpectedDenials[0].EntryID != "token-boundary" {
		t.Errorf("expected = %+v", r.ExpectedDenials)
	}
	named := entry
	named.Name = "fixed-pod"
	r = compare(t, with(named), observerCreate(""))
	wantClasses(t, "named entry", r.Violations, ClassV2)
	if len(r.UnmatchedLedgerEntries) != 1 {
		t.Errorf("unmatched = %+v", r.UnmatchedLedgerEntries)
	}
	otherNS := observerCreate("")
	otherNS.ObjectRef.Namespace = "default"
	otherID := observerCreate("")
	otherID.User.Username = revokerSA
	for label, e := range map[string]AuditEvent{"named event": observerCreate("p"), "namespace": otherNS, "identity": otherID} {
		r = compare(t, with(entry), e)
		wantClasses(t, label, r.Violations, ClassV2)
		if len(r.UnmatchedLedgerEntries) != 1 {
			t.Errorf("%s: unmatched = %+v", label, r.UnmatchedLedgerEntries)
		}
	}
	wantClasses(t, "second", compare(t, with(entry), observerCreate(""), observerCreate("")).Violations, ClassV2)
	r = compare(t, with(entry))
	wantVerdict(t, "zero events", r, VerdictFail)
	if len(r.UnmatchedLedgerEntries) != 1 || r.UnmatchedLedgerEntries[0].Remaining != 1 {
		t.Errorf("unmatched = %+v", r.UnmatchedLedgerEntries)
	}
	// audit-403 also covers a matrix-authorized call the row deliberately denies.
	authorized := Expectation{ID: "a", Kind: KindExact, MatchType: MatchAudit403, Identity: controllerSA, Verb: "get", APIGroup: "apps", Resource: "deployments", Namespace: "unguard", Name: "x", Count: one()}
	wantVerdict(t, "authorized covered", compare(t, with(authorized), event(controllerSA, "get", "apps", "deployments", "unguard", "x", 403)), VerdictPass)
}

func TestAuditComparatorWindowConsumption(t *testing.T) {
	entry := Expectation{ID: "w", Kind: KindWindow, MatchType: MatchAudit403, Identity: observerSA, Verb: "create", Resource: "pods", Namespace: "unguard"}
	window := func() *Ledger {
		f := newLedger(t)
		f.append(entry)
		f.clock.now = serverNow.Add(2 * time.Minute)
		if err := f.writer.Close(context.Background(), "w"); err != nil {
			t.Fatalf("close: %v", err)
		}
		return f.read()
	}
	r := compare(t, window(), observerCreate(""), observerCreate(""))
	wantVerdict(t, "two in window", r, VerdictPass)
	if len(r.ExpectedDenials) != 2 {
		t.Errorf("expected = %d", len(r.ExpectedDenials))
	}
	for label, offset := range map[string]time.Duration{"after": 10 * time.Minute, "before": -time.Minute} {
		late := observerCreate("")
		late.StageTimestamp = serverNow.Add(offset)
		r = compare(t, window(), late)
		wantClasses(t, label, r.Violations, ClassV2)
		if len(r.UnmatchedLedgerEntries) != 1 {
			t.Errorf("%s: unmatched = %+v", label, r.UnmatchedLedgerEntries)
		}
	}
	early := observerCreate("")
	early.StageTimestamp = serverNow.Add(-time.Minute)
	exact := entry
	exact.Kind, exact.Count = KindExact, one()
	f := newLedger(t)
	f.append(exact)
	r = compare(t, f.read(), early)
	wantVerdict(t, "write after traffic", r, VerdictFail)
	if len(r.LedgerIntegrityErrors) != 1 {
		t.Errorf("integrity = %v", r.LedgerIntegrityErrors)
	}
	// Ledger file order decides between two fitting entries.
	f = newLedger(t)
	f.append(exact)
	second := exact
	second.ID = "second"
	f.append(second)
	r = compare(t, f.read(), observerCreate(""))
	if len(r.ExpectedDenials) != 1 || r.ExpectedDenials[0].EntryID != "w" || len(r.UnmatchedLedgerEntries) != 1 || r.UnmatchedLedgerEntries[0].ID != "second" {
		t.Errorf("order: %+v %+v", r.ExpectedDenials, r.UnmatchedLedgerEntries)
	}
}

func TestAuditComparatorCoverageAndScaffolding(t *testing.T) {
	scaffold := event(controllerSA, "get", "apps", "deployments", "unguard", "x", 200)
	scaffold.UserAgent = harnessUA
	r := compare(t, &Ledger{}, scaffold)
	if len(r.ExercisedRules) != 0 || r.Stats.Scaffolding != (ScaffoldingStats{Events: 1}) || len(r.DormantRules) == 0 {
		t.Errorf("scaffold: exercised %v stats %+v", r.ExercisedRules, r.Stats.Scaffolding)
	}
	total := len(r.DormantRules)
	prefixed := scaffold
	prefixed.UserAgent = harnessUA + "/extra"
	r = compare(t, &Ledger{}, prefixed)
	want := RuleRef{Identity: controllerSA, Role: "kimera-controller-managed", APIGroup: "apps", Resource: "deployments", Verb: "get"}
	if !slices.Equal(r.ExercisedRules, []RuleRef{want}) || len(r.DormantRules) != total-1 {
		t.Errorf("exercised = %v", r.ExercisedRules)
	}
	bad := event(controllerSA, "delete", "apps", "deployments", "unguard", "x", 200)
	bad.UserAgent = harnessUA
	r = compare(t, &Ledger{}, bad)
	wantClasses(t, "harness violation", r.Violations, ClassV1)
	if r.Stats.Scaffolding.Violations != 1 {
		t.Errorf("scaffolding = %+v", r.Stats.Scaffolding)
	}
	r = compare(t, &Ledger{}, event(revokerSA, "create", "validation.kimera.dev", "approvalnonces", "", "", 201))
	if r.Stats.RevokerEvents != 1 {
		t.Errorf("revokerEvents = %d", r.Stats.RevokerEvents)
	}
}

func TestAuditComparatorReportAndFailClosedInputs(t *testing.T) {
	out, err := json.Marshal(compare(t, &Ledger{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"verdict":"pass"`, `"violations":[]`, `"anomalies":[]`, `"exercisedRules":[]`, `"dormantRules":[{`, `"expectedDenials":[]`,
		`"unmatchedLedgerEntries":[]`, `"ledgerIntegrityErrors":[]`, `"openWatch":0`, `"truncated":0`, `"scaffolding":{`, `"evidenceAnomalies":[]`, `"auditHealth":{"healthy":true`} {
		if !strings.Contains(string(out), key) {
			t.Errorf("report lacks %s: %s", key, out)
		}
	}
	input := Input{Matrix: loadMatrix(t), Ledger: &Ledger{}, Inventory: loadInventory(t), AuditFileAnomalies: []string{"kube-apiserver-audit.log.1"}}
	r, err := Compare(input)
	if err != nil {
		t.Fatal(err)
	}
	wantVerdict(t, "zero health", r, VerdictFail)
	if !slices.Equal(r.Stats.EvidenceAnomalies, input.AuditFileAnomalies) {
		t.Errorf("anomalies = %v", r.Stats.EvidenceAnomalies)
	}
	for label, mutate := range map[string]func(*rbacgen.Rule){
		"bind":              func(rule *rbacgen.Rule) { rule.Verbs = []string{"bind"} },
		"escalate":          func(rule *rbacgen.Rule) { rule.Verbs = []string{"escalate"} },
		"wildcard verb":     func(rule *rbacgen.Rule) { rule.Verbs = []string{"*"} },
		"wildcard resource": func(rule *rbacgen.Rule) { rule.Resources = []string{"*"} },
		"wildcard sub":      func(rule *rbacgen.Rule) { rule.Resources = []string{"pods/*"} },
		"wildcard group":    func(rule *rbacgen.Rule) { rule.APIGroups = []string{"*"} },
	} {
		bad := input
		bad.Matrix = loadMatrix(t)
		mutate(&bad.Matrix.Controller.Roles[0].Rules[0])
		if _, err := Compare(bad); err == nil {
			t.Errorf("%s: matrix accepted", label)
		}
	}
	for label, in := range map[string]Input{"nil matrix": {Ledger: &Ledger{}}, "nil ledger": {Matrix: loadMatrix(t)}} {
		if _, err := Compare(in); err == nil {
			t.Errorf("%s: accepted", label)
		}
	}
}
