//go:build envtest

package apimatrix

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

func recipeKind() kindUnderTest   { return kindsUnderTest()[0] }
func runKind() kindUnderTest      { return kindsUnderTest()[1] }
func approvalKind() kindUnderTest { return kindsUnderTest()[2] }
func nonceKind() kindUnderTest    { return kindsUnderTest()[3] }
func planKind() kindUnderTest     { return kindsUnderTest()[4] }
func pbKind() kindUnderTest       { return kindsUnderTest()[5] }
func ebKind() kindUnderTest       { return kindsUnderTest()[6] }

func testRecipeRejections(t *testing.T, admin, ordinary caller, write func(obj)) {
	t.Helper()
	k := recipeKind()
	v1cases := []defectCase{
		{"version-v0", nil, func(o obj) { specOf(o)["version"] = "validation-recipe/v0" }, []string{"spec.version"}},
		{"version-v3", nil, func(o obj) { specOf(o)["version"] = "validation-recipe/v3" }, []string{"spec.version"}},
		{"version-uppercase", nil, func(o obj) { specOf(o)["version"] = "VALIDATION-RECIPE/V1" }, []string{"spec.version"}},
		{"version-empty", nil, func(o obj) { specOf(o)["version"] = "" }, []string{"spec.version"}},
		{"risk-not-read-only", nil, func(o obj) { specOf(o)["risk"] = "mutating" }, []string{"spec"}},
		{"trustedop-wrong", nil, func(o obj) { specOf(o)["trustedOperation"] = "run_probe" }, []string{"spec"}},
		{"cleanup-not-none", nil, func(o obj) { specOf(o)["cleanup"] = "rollback" }, []string{"spec"}},
		{"operations-present", nil, func(o obj) {
			specOf(o)["operations"] = []obj{{"type": "mutate_deployment", "parameters": []obj{}}}
		}, []string{"spec"}},
		{"budgets-present", nil, func(o obj) {
			specOf(o)["budgets"] = obj{"operations": 1, "mutations": 1, "wallClockSeconds": 60, "concurrency": 1}
		}, []string{"spec"}},
		{"precondition-outside", nil, func(o obj) {
			specOf(o)["preconditions"] = []string{"namespace_exists", "bogus_precondition"}
		}, []string{"spec.preconditions[1]"}},
		{"signal-outside", nil, func(o obj) {
			specOf(o)["expectedSignals"] = []string{"bogus_signal"}
		}, []string{"spec.expectedSignals[0]"}},
		{"evidence-req-outside", nil, func(o obj) {
			specOf(o)["evidenceRequirements"] = []string{"bogus_requirement"}
		}, []string{"spec.evidenceRequirements[0]"}},
		{"capability-outside", nil, func(o obj) {
			specOf(o)["requiredCapabilities"] = []string{"bogus_capability"}
		}, []string{"spec.requiredCapabilities[0]"}},
		{"duplicate-preconditions", nil, func(o obj) {
			specOf(o)["preconditions"] = []string{"namespace_exists", "namespace_exists"}
		}, []string{"spec.preconditions[1]"}},
		{"empty-preconditions", nil, func(o obj) {
			specOf(o)["preconditions"] = []string{}
		}, []string{"spec.preconditions"}},
		{"namespace-not-dns", nil, func(o obj) {
			specOf(o)["targetSelector"] = obj{"namespaces": []string{"Invalid_NS"}}
		}, []string{"spec.targetSelector.namespaces[0]"}},
		{"empty-namespaces", nil, func(o obj) {
			specOf(o)["targetSelector"] = obj{"namespaces": []string{}}
		}, []string{"spec.targetSelector.namespaces"}},
	}
	rejectRows(t, ordinary, admin, write, k, "create-reject", v1cases)

	v2cases := []defectCase{
		{"v2-trustedop-present", validRecipeV2, func(o obj) { specOf(o)["trustedOperation"] = "assess_namespace" }, []string{"spec"}},
		{"v2-operations-absent", validRecipeV2, func(o obj) { delete(specOf(o), "operations") }, []string{"spec"}},
		{"v2-operations-empty", validRecipeV2, func(o obj) { specOf(o)["operations"] = []obj{} }, []string{"spec.operations"}},
		{"v2-operation-no-type", validRecipeV2, func(o obj) {
			specOf(o)["operations"] = []obj{{"parameters": []obj{}}}
		}, []string{"spec.operations[0].type"}},
		{"v2-operation-type-upper", validRecipeV2, func(o obj) {
			specOf(o)["operations"] = []obj{{"type": "Mutate_Deployment", "parameters": []obj{}}}
		}, []string{"spec.operations[0].type"}},
		{"v2-risk-uppercase", validRecipeV2, func(o obj) { specOf(o)["risk"] = "Mutating" }, []string{"spec.risk"}},
		{"v2-cleanup-uppercase", validRecipeV2, func(o obj) { specOf(o)["cleanup"] = "Rollback" }, []string{"spec.cleanup"}},
		{"v2-risk-over-64", validRecipeV2, func(o obj) { specOf(o)["risk"] = strings.Repeat("r", 65) }, []string{"spec.risk"}},
		{"v2-budgets-absent", validRecipeV2, func(o obj) { delete(specOf(o), "budgets") }, []string{"spec"}},
		{"v2-budgets-no-mutations", validRecipeV2, func(o obj) {
			specOf(o)["budgets"] = obj{"operations": 1, "wallClockSeconds": 60, "concurrency": 1}
		}, []string{"spec.budgets.mutations"}},
		{"v2-zero-operations-budget", validRecipeV2, func(o obj) {
			specOf(o)["budgets"].(obj)["operations"] = 0
		}, []string{"spec.budgets.operations"}},
		{"v2-negative-wallclock", validRecipeV2, func(o obj) {
			specOf(o)["budgets"].(obj)["wallClockSeconds"] = -5
		}, []string{"spec.budgets.wallClockSeconds"}},
		{"v2-zero-concurrency", validRecipeV2, func(o obj) {
			specOf(o)["budgets"].(obj)["concurrency"] = 0
		}, []string{"spec.budgets.concurrency"}},
		{"v2-observational-outside", validRecipeV2, func(o obj) {
			specOf(o)["preconditions"] = []string{"bogus_precondition"}
		}, []string{"spec.preconditions[0]"}},
		// Flat parameters (A2.4): array bounds, entry shape and key uniqueness.
		{"v2-params-33", validRecipeV2, func(o obj) {
			params := make([]obj, 33)
			for i := range params {
				params[i] = obj{"name": fmt.Sprintf("key%02d", i), "value": "v"}
			}
			specOf(o)["operations"] = []obj{{"type": "mutate_deployment", "parameters": params}}
		}, []string{"spec.operations[0].parameters"}},
		{"v2-param-name-shape", validRecipeV2, func(o obj) {
			specOf(o)["operations"] = []obj{{"type": "mutate_deployment",
				"parameters": []obj{{"name": "0leading-digit", "value": "v"}}}}
		}, []string{"spec.operations[0].parameters[0].name"}},
		{"v2-param-value-1025", validRecipeV2, func(o obj) {
			specOf(o)["operations"] = []obj{{"type": "mutate_deployment",
				"parameters": []obj{{"name": "key", "value": strings.Repeat("v", 1025)}}}}
		}, []string{"spec.operations[0].parameters[0].value"}},
		{"v2-param-name-65", validRecipeV2, func(o obj) {
			specOf(o)["operations"] = []obj{{"type": "mutate_deployment",
				"parameters": []obj{{"name": strings.Repeat("n", 65), "value": "v"}}}}
		}, []string{"spec.operations[0].parameters[0].name"}},
		{"v2-param-no-value", validRecipeV2, func(o obj) {
			specOf(o)["operations"] = []obj{{"type": "mutate_deployment",
				"parameters": []obj{{"name": "key"}}}}
		}, []string{"spec.operations[0].parameters[0].value"}},
		{"v2-param-duplicate", validRecipeV2, func(o obj) {
			specOf(o)["operations"] = []obj{{"type": "mutate_deployment",
				"parameters": []obj{{"name": "key", "value": "a"}, {"name": "key", "value": "b"}}}}
		}, []string{"spec.operations[0].parameters[1]"}},
		{"v2-operations-65", validRecipeV2, func(o obj) {
			ops := make([]obj, 65)
			for i := range ops {
				ops[i] = obj{"type": "mutate_deployment", "parameters": []obj{}}
			}
			specOf(o)["operations"] = ops
		}, []string{"spec.operations"}},
		{"v2-budget-over-max", validRecipeV2, func(o obj) {
			specOf(o)["budgets"].(obj)["operations"] = 129
		}, []string{"spec.budgets.operations"}},
	}
	rejectRows(t, ordinary, admin, write, k, "create-reject", v2cases)

	// Valid v2 acceptance: the mutation-domain shape the version rules require.
	object := validRecipeV2("rc1-v2-accept")
	collection := collectionOf(k)
	r := ordinary("POST", collection+strictQuery, jsonType, object)
	get := admin("GET", collection+"/rc1-v2-accept", jsonType, nil)
	write(obj{"family": "accept", "kind": k.Kind, "variant": "v2", "plural": k.Plural, "request": object, "response": r, "get": get})
	if r.Code != 201 {
		t.Errorf("accept v2 recipe: HTTP %d: %v", r.Code, r.Body["message"])
	}
}

func testRunRejections(t *testing.T, admin, ordinary caller, write func(obj)) {
	t.Helper()
	k := runKind()
	cases := []defectCase{
		{"reciperef-invalid", nil, func(o obj) { specOf(o)["recipeRef"] = "Invalid_Ref" }, []string{"spec.recipeRef"}},
		{"recipedigest-upper", nil, func(o obj) { specOf(o)["recipeDigest"] = strings.ToUpper(hex64('a')) }, []string{"spec.recipeDigest"}},
		{"recipedigest-63", nil, func(o obj) { specOf(o)["recipeDigest"] = hex64('a')[:63] }, []string{"spec.recipeDigest"}},
		{"plandigest-missing", nil, func(o obj) { delete(specOf(o), "planDigest") }, []string{"spec.planDigest"}},
		{"zero-namespaces", nil, func(o obj) {
			specOf(o)["target"] = obj{"namespaces": []obj{}}
		}, []string{"spec.target.namespaces"}},
		{"nine-namespaces", nil, func(o obj) {
			entries := make([]obj, 9)
			for i := range entries {
				entries[i] = obj{"name": string(rune('a' + i))}
			}
			specOf(o)["target"] = obj{"namespaces": entries}
		}, []string{"spec.target.namespaces"}},
		{"dup-namespaces", nil, func(o obj) {
			specOf(o)["target"] = obj{"namespaces": []obj{{"name": "unguard"}, {"name": "unguard"}}}
		}, []string{"spec.target.namespaces[1]"}},
		{"namespace-not-dns", nil, func(o obj) {
			specOf(o)["target"] = obj{"namespaces": []obj{{"name": "Invalid_NS"}}}
		}, []string{"spec.target.namespaces[0].name"}},
		{"deadline-absent", nil, func(o obj) { delete(specOf(o), "deadline") }, []string{"spec.deadline"}},
		{"deadline-malformed", nil, func(o obj) { specOf(o)["deadline"] = "not-a-date" }, []string{"spec.deadline"}},
		{"deadline-no-timezone", nil, func(o obj) { specOf(o)["deadline"] = "2027-01-15T00:00:00" }, []string{"spec.deadline"}},
		// R1 acceptance evidence: RFC 3339 permits arbitrary fractional digits, so an oversize
		// fractional-second string is the canonical unbounded-time probe. 37 characters of
		// valid shape must be rejected by the structural maxLength 32.
		{"deadline-oversize-fraction", nil, func(o obj) {
			specOf(o)["deadline"] = "2027-01-15T00:00:00.0000000000000001Z"
		}, []string{"spec.deadline"}},
		{"deadline-33-chars", nil, func(o obj) {
			specOf(o)["deadline"] = "2027-01-15T00:00:00.123456789012Z"
		}, []string{"spec.deadline"}},
		{"zero-budget-override", nil, func(o obj) {
			specOf(o)["budget"] = obj{"operations": 0}
		}, []string{"spec.budget.operations"}},
		{"budget-over-max", nil, func(o obj) {
			specOf(o)["budget"] = obj{"wallClockSeconds": 86401}
		}, []string{"spec.budget.wallClockSeconds"}},
		{"empty-budget", nil, func(o obj) {
			specOf(o)["budget"] = obj{}
		}, []string{"spec.budget"}},
		// A4 nested exact-target shape: entry shape, key uniqueness and per-namespace bounds.
		// A wrong-namespace workload is unrepresentable by construction; no membership CEL
		// exists or is needed.
		{"workload-uid-shape", nil, func(o obj) {
			firstWorkload(o)["uid"] = "not-a-uuid"
		}, []string{"spec.target.namespaces[0].workloads[0].uid"}},
		{"workload-kind-absent", nil, func(o obj) {
			delete(firstWorkload(o), "kind")
		}, []string{"spec.target.namespaces[0].workloads[0].kind"}},
		{"workload-kind-129", nil, func(o obj) {
			firstWorkload(o)["kind"] = strings.Repeat("K", 129)
		}, []string{"spec.target.namespaces[0].workloads[0].kind"}},
		{"workload-name-not-dns", nil, func(o obj) {
			firstWorkload(o)["name"] = "Invalid_Name"
		}, []string{"spec.target.namespaces[0].workloads[0].name"}},
		{"workloads-9-in-namespace", nil, func(o obj) {
			entries := make([]obj, 9)
			for i := range entries {
				entries[i] = obj{"kind": "Deployment", "name": "x", "uid": distinctUUID(i)}
			}
			specOf(o)["target"].(obj)["namespaces"].([]obj)[0]["workloads"] = entries
		}, []string{"spec.target.namespaces[0].workloads"}},
		{"workload-duplicate-uid", nil, func(o obj) {
			entry := firstWorkload(o)
			specOf(o)["target"].(obj)["namespaces"].([]obj)[0]["workloads"] = []obj{entry, cloneObj(entry)}
		}, []string{"spec.target.namespaces[0].workloads[1]"}},
	}
	rejectRows(t, ordinary, admin, write, k, "create-reject", cases)

	// Namespace-scope acceptance: namespace entries without workloads are valid per the
	// receipt semantics.
	{
		collection := collectionOf(k)
		object := validRun("run-accept-nsscope")
		delete(specOf(object)["target"].(obj)["namespaces"].([]obj)[0], "workloads")
		r := ordinary("POST", collection+strictQuery, jsonType, object)
		get := admin("GET", collection+"/run-accept-nsscope", jsonType, nil)
		write(obj{"family": "accept", "kind": k.Kind, "variant": "namespace-scope", "plural": k.Plural, "request": object, "response": r, "get": get})
		if r.Code != 201 {
			t.Errorf("accept namespace-scope run: HTTP %d: %v", r.Code, r.Body["message"])
		}
	}
	// Mixed acceptance: one namespace entry pinning workloads beside entries without any.
	{
		collection := collectionOf(k)
		object := validRun("run-accept-mixed")
		specOf(object)["target"].(obj)["namespaces"] = append(
			specOf(object)["target"].(obj)["namespaces"].([]obj),
			obj{"name": "other"}, obj{"name": "third"})
		r := ordinary("POST", collection+strictQuery, jsonType, object)
		get := admin("GET", collection+"/run-accept-mixed", jsonType, nil)
		write(obj{"family": "accept", "kind": k.Kind, "variant": "mixed-empty-present", "plural": k.Plural, "request": object, "response": r, "get": get})
		if r.Code != 201 {
			t.Errorf("accept mixed run: HTTP %d: %v", r.Code, r.Body["message"])
		}
	}
	// Boundary acceptances: 8 workloads in one namespace, 8 namespaces, and the constructed
	// maximum of 8 namespaces times 8 workloads (exactly 64 explicit workloads).
	{
		collection := collectionOf(k)
		object := validRun("run-accept-8-workloads")
		entries := make([]obj, 8)
		for i := range entries {
			entries[i] = obj{"kind": "Deployment", "name": "x", "uid": distinctUUID(i)}
		}
		specOf(object)["target"].(obj)["namespaces"].([]obj)[0]["workloads"] = entries
		r := ordinary("POST", collection+strictQuery, jsonType, object)
		get := admin("GET", collection+"/run-accept-8-workloads", jsonType, nil)
		write(obj{"family": "accept", "kind": k.Kind, "variant": "8-workloads-one-namespace", "plural": k.Plural, "request": object, "response": r, "get": get})
		if r.Code != 201 {
			t.Errorf("accept 8-workloads run: HTTP %d: %v", r.Code, r.Body["message"])
		}
	}
	{
		collection := collectionOf(k)
		object := validRun("run-accept-8-namespaces")
		entries := make([]obj, 8)
		for i := range entries {
			entries[i] = obj{"name": string(rune('a' + i))}
		}
		specOf(object)["target"].(obj)["namespaces"] = entries
		r := ordinary("POST", collection+strictQuery, jsonType, object)
		get := admin("GET", collection+"/run-accept-8-namespaces", jsonType, nil)
		write(obj{"family": "accept", "kind": k.Kind, "variant": "8-namespaces", "plural": k.Plural, "request": object, "response": r, "get": get})
		if r.Code != 201 {
			t.Errorf("accept 8-namespaces run: HTTP %d: %v", r.Code, r.Body["message"])
		}
	}
	{
		collection := collectionOf(k)
		object := validRun("run-accept-64-maximal")
		entries := make([]obj, 8)
		for ns := range entries {
			workloads := make([]obj, 8)
			for wl := range workloads {
				workloads[wl] = obj{"kind": "Deployment", "name": "x", "uid": distinctUUID(ns*8 + wl)}
			}
			entries[ns] = obj{"name": string(rune('a' + ns)), "workloads": workloads}
		}
		specOf(object)["target"].(obj)["namespaces"] = entries
		r := ordinary("POST", collection+strictQuery, jsonType, object)
		get := admin("GET", collection+"/run-accept-64-maximal", jsonType, nil)
		write(obj{"family": "accept", "kind": k.Kind, "variant": "64-workloads-maximal", "plural": k.Plural, "request": object, "response": r, "get": get})
		if r.Code != 201 {
			t.Errorf("accept 64-maximal run: HTTP %d: %v", r.Code, r.Body["message"])
		}
	}
	// Boundary acceptance: nanosecond-precision RFC 3339 in 30 characters is accepted.
	{
		collection := collectionOf(k)
		object := validRun("run-accept-nanotime")
		specOf(object)["deadline"] = "2027-01-15T00:00:00.123456789Z"
		r := ordinary("POST", collection+strictQuery, jsonType, object)
		get := admin("GET", collection+"/run-accept-nanotime", jsonType, nil)
		write(obj{"family": "accept", "kind": k.Kind, "variant": "nanotime", "plural": k.Plural, "request": object, "response": r, "get": get})
		if r.Code != 201 {
			t.Errorf("accept nanotime run: HTTP %d: %v", r.Code, r.Body["message"])
		}
	}
}

const (
	uuidA = "1b6c8d2e-4f5a-4b6c-9d7e-0f1a2b3c4d5e"
	uuidB = "2c7d9e3f-5a6b-4c7d-8e9f-1a2b3c4d5e6f"
)

func validReceipt() obj {
	return obj{"operation_id": uuidA, "run_id": uuidB, "state": "applied"}
}

// seedRun creates one accepted run and returns its stored form.
func seedRun(t *testing.T, admin caller, write func(obj), name string) obj {
	t.Helper()
	collection := collectionOf(runKind())
	object := validRun(name)
	r := admin("POST", collection+strictQuery, jsonType, object)
	if r.Code != 201 {
		t.Fatalf("seed run %s: HTTP %d: %v", name, r.Code, r.Body["message"])
	}
	return r.Body
}

func statusWrite(statusWriter caller, collection, name string, seed obj, status obj) (obj, reply) {
	request := cloneObj(seed)
	request["status"] = status
	return request, statusWriter("PUT", collection+"/"+name+"/status"+strictQuery, jsonType, request)
}

func testRunStatus(t *testing.T, admin, ordinary, statusWriter caller, write func(obj)) {
	t.Helper()
	collection := collectionOf(runKind())

	// Contract-conformant status accepted: valid phase, one complete condition, one receipt
	// carrying exactly the pinned keys.
	seed := seedRun(t, admin, write, "run-status-accept")
	status := obj{
		"phase":              "Executing",
		"observedGeneration": 1,
		"conditions": []obj{{
			"type": "Progressing", "status": "True", "reason": "MutationApplied",
			"message": "mutation applied", "lastTransitionTime": "2027-01-15T00:00:00Z",
		}},
		"receipts": []obj{validReceipt()},
	}
	request, r := statusWrite(statusWriter, collection, "run-status-accept", seed, status)
	get := admin("GET", collection+"/run-status-accept", jsonType, nil)
	write(obj{"family": "status-accept", "kind": "ValidationRun", "plural": k(runKind()), "request": request, "before": seed, "response": r, "get": get})
	if r.Code != 200 {
		t.Errorf("run status accept: HTTP %d: %v", r.Code, r.Body["message"])
	}

	// Status violation matrix, exact-attribution expectations in the full status. form.
	type statusCase struct {
		name   string
		status obj
		expect []string
	}
	longResult := strings.Repeat("r", 256)
	cases := []statusCase{
		{"phase-outside", obj{"phase": "Bogus"}, []string{"status.phase"}},
		{"outcome-outside", obj{"phase": "Completed", "outcome": "Bogus"}, []string{"status.outcome"}},
		{"outcome-with-executing", obj{"phase": "Executing", "outcome": "Succeeded"}, []string{"status"}},
		{"receipt-no-operation-id", obj{"phase": "Executing", "receipts": []obj{{"run_id": uuidB, "state": "applied"}}}, []string{"status.receipts[0].operation_id"}},
		{"receipt-no-state", obj{"phase": "Executing", "receipts": []obj{{"operation_id": uuidA, "run_id": uuidB}}}, []string{"status.receipts[0].state"}},
		{"receipt-state-outside", obj{"phase": "Executing", "receipts": []obj{mergeObj(validReceipt(), obj{"state": "bogus"})}}, []string{"status.receipts[0].state"}},
		{"receipt-opid-not-uuid", obj{"phase": "Executing", "receipts": []obj{mergeObj(validReceipt(), obj{"operation_id": "not-a-uuid"})}}, []string{"status.receipts[0].operation_id"}},
		{"receipt-targetuid-256", obj{"phase": "Executing", "receipts": []obj{mergeObj(validReceipt(), obj{"target_uid": strings.Repeat("t", 256)})}}, []string{"status.receipts[0].target_uid"}},
		{"receipt-result-256", obj{"phase": "Executing", "receipts": []obj{mergeObj(validReceipt(), obj{"result": longResult})}}, []string{"status.receipts[0].result"}},
		{"receipt-bundleref-513", obj{"phase": "Executing", "receipts": []obj{mergeObj(validReceipt(), obj{"bundle_ref": strings.Repeat("b", 513)})}}, []string{"status.receipts[0].bundle_ref"}},
		{"receipt-digest-129", obj{"phase": "Executing", "receipts": []obj{mergeObj(validReceipt(), obj{"digest": strings.Repeat("d", 129)})}}, []string{"status.receipts[0].digest"}},
		// R1 acceptance evidence on the condition timestamp: 37 characters of valid RFC 3339
		// fractional-second shape rejected structurally.
		{"condition-ltt-oversize", obj{"phase": "Executing", "conditions": []obj{{
			"type": "Progressing", "status": "True", "reason": "MutationApplied", "message": "m",
			"lastTransitionTime": "2027-01-15T00:00:00.0000000000000001Z",
		}}}, []string{"status.conditions[0].lastTransitionTime"}},
		{"condition-message-2049", obj{"phase": "Executing", "conditions": []obj{{
			"type": "Progressing", "status": "True", "reason": "MutationApplied",
			"message": strings.Repeat("m", 2049), "lastTransitionTime": "2027-01-15T00:00:00Z",
		}}}, []string{"status.conditions[0].message"}},
		{"condition-type-129", obj{"phase": "Executing", "conditions": []obj{{
			"type": strings.Repeat("T", 129), "status": "True", "reason": "MutationApplied",
			"message": "m", "lastTransitionTime": "2027-01-15T00:00:00Z",
		}}}, []string{"status.conditions[0].type"}},
		{"condition-reason-colon", obj{"phase": "Executing", "conditions": []obj{{
			"type": "Progressing", "status": "True", "reason": "Has:Colon", "message": "m", "lastTransitionTime": "2027-01-15T00:00:00Z",
		}}}, []string{"status.conditions[0].reason"}},
		{"outcome-terminal-accepted", obj{"phase": "Completed", "outcome": "Succeeded", "fixedCompletionOutcome": "Succeeded"}, nil},
	}
	for _, c := range cases {
		name := "run-stat-" + c.name
		seed := seedRun(t, admin, write, name)
		request, r := statusWrite(statusWriter, collection, name, seed, c.status)
		get := admin("GET", collection+"/"+name, jsonType, nil)
		if c.expect == nil {
			write(obj{"family": "status-accept", "kind": "ValidationRun", "plural": k(runKind()), "defect": c.name,
				"request": request, "before": seed, "response": r, "get": get})
			if r.Code != 200 {
				t.Errorf("run status %s: HTTP %d: %v", c.name, r.Code, r.Body["message"])
			}
			continue
		}
		rejectStatusWrite(t, "ValidationRun", k(runKind()), c.name, c.expect, seed, request, r, get, write)
	}

	// 65 receipts and 9 conditions exceed the array bounds.
	receipts := make([]obj, 65)
	for i := range receipts {
		receipts[i] = obj{"operation_id": distinctUUID(i), "run_id": uuidB, "state": "applied"}
	}
	name := "run-stat-65-receipts"
	seed = seedRun(t, admin, write, name)
	request, r = statusWrite(statusWriter, collection, name, seed, obj{"phase": "Executing", "receipts": receipts})
	get = admin("GET", collection+"/"+name, jsonType, nil)
	rejectStatusWrite(t, "ValidationRun", k(runKind()), "65-receipts", []string{"status.receipts"}, seed, request, r, get, write)

	conditions := make([]obj, 9)
	for i := range conditions {
		conditions[i] = obj{"type": fmt.Sprintf("Condition%d", i), "status": "True", "reason": "Observed", "message": "observed", "lastTransitionTime": "2027-01-15T00:00:00Z"}
	}
	name = "run-stat-9-conditions"
	seed = seedRun(t, admin, write, name)
	request, r = statusWrite(statusWriter, collection, name, seed, obj{"phase": "Executing", "conditions": conditions})
	get = admin("GET", collection+"/"+name, jsonType, nil)
	rejectStatusWrite(t, "ValidationRun", k(runKind()), "9-conditions", []string{"status.conditions"}, seed, request, r, get, write)
}

func distinctUUID(i int) string {
	return fmt.Sprintf("00000000-0000-4000-8000-%012x", i)
}

// firstWorkload returns the first workload entry of the first namespace entry of a run
// fixture built by validRun, for in-place mutation.
func firstWorkload(object obj) obj {
	return specOf(object)["target"].(obj)["namespaces"].([]obj)[0]["workloads"].([]obj)[0]
}

func mergeObj(base, extra obj) obj {
	out := cloneObj(base)
	for key, value := range extra {
		out[key] = value
	}
	return out
}

func k(kind kindUnderTest) string { return kind.Plural }

func testApprovalRejections(t *testing.T, admin, ordinary, statusWriter caller, write func(obj)) {
	t.Helper()
	k := approvalKind()
	long := strings.Repeat("a", 1366)
	cases := []defectCase{
		{"receipt-two-segments", nil, func(o obj) { specOf(o)["receipt"] = "aaa.bbb" }, []string{"spec.receipt"}},
		{"receipt-four-segments", nil, func(o obj) { specOf(o)["receipt"] = "aaa.bbb.ccc.ddd" }, []string{"spec.receipt"}},
		{"receipt-empty-segment", nil, func(o obj) { specOf(o)["receipt"] = "aaa..ccc" }, []string{"spec.receipt"}},
		{"receipt-over-4096", nil, func(o obj) {
			specOf(o)["receipt"] = long + "." + long + "." + long + "aaaaa"
		}, []string{"spec.receipt"}},
		{"receipt-invalid-chars", nil, func(o obj) { specOf(o)["receipt"] = "aa+aa.bbb.ccc" }, []string{"spec.receipt"}},
	}
	rejectRows(t, ordinary, admin, write, k, "create-reject", cases)

	// Status coherence matrix.
	collection := collectionOf(k)
	type statusCase struct {
		name   string
		status obj
		expect []string
	}
	cases2 := []statusCase{
		{"consumedby-without-at", obj{"verification": "Verified", "consumedBy": uuidA}, []string{"status"}},
		{"consumedat-without-by", obj{"verification": "Verified", "consumedAt": "2027-01-15T00:30:00Z"}, []string{"status"}},
		{"consumption-with-denied", obj{"verification": "Denied", "consumedBy": uuidA, "consumedAt": "2027-01-15T00:30:00Z"}, []string{"status"}},
		{"consumedby-not-uuid", obj{"verification": "Verified", "consumedBy": "not-a-uuid", "consumedAt": "2027-01-15T00:30:00Z"}, []string{"status.consumedBy"}},
		{"verification-outside", obj{"verification": "Unknown"}, []string{"status.verification"}},
		{"consumedat-oversize", obj{"verification": "Verified", "consumedBy": uuidA, "consumedAt": "2027-01-15T00:30:00.0000000000000001Z"}, []string{"status.consumedAt"}},
	}
	for _, c := range cases2 {
		name := "appr-stat-" + c.name
		object := validApproval(name)
		seed := ordinary("POST", collection+strictQuery, jsonType, object)
		if seed.Code != 201 {
			t.Fatalf("seed approval %s: HTTP %d", name, seed.Code)
		}
		request := cloneObj(seed.Body)
		request["status"] = c.status
		r := statusWriter("PUT", collection+"/"+name+"/status"+strictQuery, jsonType, request)
		get := admin("GET", collection+"/"+name, jsonType, nil)
		rejectStatusWrite(t, k.Kind, k.Plural, c.name, c.expect, seed.Body, request, r, get, write)
	}

	// Verified status with coherent consumption accepted; consumedBy immutable once set.
	name := "appr-consume"
	seed := ordinary("POST", collection+strictQuery, jsonType, validApproval(name))
	if seed.Code != 201 {
		t.Fatalf("seed approval %s: HTTP %d", name, seed.Code)
	}
	consumed := obj{"verification": "Verified", "consumedBy": uuidA, "consumedAt": "2027-01-15T00:30:00Z"}
	request := cloneObj(seed.Body)
	request["status"] = consumed
	r := statusWriter("PUT", collection+"/"+name+"/status"+strictQuery, jsonType, request)
	write(obj{"family": "status-accept", "kind": k.Kind, "plural": k.Plural, "request": request, "before": seed.Body, "response": r,
		"get": admin("GET", collection+"/"+name, jsonType, nil)})
	if r.Code != 200 {
		t.Errorf("approval consumption status: HTTP %d: %v", r.Code, r.Body["message"])
	}
	request2 := cloneObj(r.Body)
	request2["status"].(obj)["consumedBy"] = uuidB
	r2 := statusWriter("PUT", collection+"/"+name+"/status"+strictQuery, jsonType, request2)
	get := admin("GET", collection+"/"+name, jsonType, nil)
	rejectStatusWrite(t, k.Kind, k.Plural, "consumedby-mutation", []string{"status"}, r.Body, request2, r2, get, write)
}

func testNonceRejections(t *testing.T, admin, ordinary caller, write func(obj)) {
	t.Helper()
	k := nonceKind()
	cases := []defectCase{
		{"state-outside", nil, func(o obj) { specOf(o)["state"] = "Active" }, []string{"spec.state"}},
		{"receiptdigest-bad", nil, func(o obj) { specOf(o)["receiptDigest"] = "nothex" }, []string{"spec.receiptDigest"}},
		{"keyid-bad", nil, func(o obj) { specOf(o)["keyId"] = strings.ToUpper(hex64('d')) }, []string{"spec.keyId"}},
		{"issuer-absent", nil, func(o obj) { delete(specOf(o), "issuer") }, []string{"spec.issuer"}},
		{"issuer-over-256", nil, func(o obj) { specOf(o)["issuer"] = strings.Repeat("i", 257) }, []string{"spec.issuer"}},
		{"expiresat-absent", nil, func(o obj) { delete(specOf(o), "expiresAt") }, []string{"spec.expiresAt"}},
		{"expiresat-oversize", nil, func(o obj) {
			specOf(o)["expiresAt"] = "2027-01-15T01:00:00.0000000000000001Z"
		}, []string{"spec.expiresAt"}},
		{"consumedat-oversize", nil, func(o obj) {
			specOf(o)["consumedAt"] = "2027-01-15T00:30:00.0000000000000001Z"
		}, []string{"spec.consumedAt"}},
		{"consumedby-without-at", validNonceRevoked, func(o obj) {
			delete(specOf(o), "revokedAt")
			delete(specOf(o), "revocationReason")
			specOf(o)["state"] = "Consumed"
			specOf(o)["consumedBy"] = uuidA
		}, []string{"spec"}},
		{"revreason-without-at", validNonceRevoked, func(o obj) {
			delete(specOf(o), "revokedAt")
		}, []string{"spec"}},
		{"consumed-with-revokedat", nil, func(o obj) {
			specOf(o)["revokedAt"] = "2027-01-14T12:00:00Z"
		}, []string{"spec"}},
		{"revoked-with-consumedby", validNonceRevoked, func(o obj) {
			specOf(o)["consumedBy"] = uuidA
			specOf(o)["consumedAt"] = "2027-01-15T00:30:00Z"
		}, []string{"spec"}},
		{"revreason-over-512", validNonceRevoked, func(o obj) {
			specOf(o)["revocationReason"] = strings.Repeat("r", 513)
		}, []string{"spec.revocationReason"}},
		{"consumedby-not-uuid", nil, func(o obj) { specOf(o)["consumedBy"] = "not-a-uuid" }, []string{"spec.consumedBy"}},
	}
	rejectRows(t, ordinary, admin, write, k, "create-reject", cases)
}

func testPlanRejections(t *testing.T, admin, ordinary caller, write func(obj)) {
	t.Helper()
	k := planKind()
	cases := []defectCase{
		{"changekind-outside", nil, func(o obj) {
			specOf(o)["changeSet"] = []obj{{"kind": "RestartPod", "parameters": []obj{}}}
		}, []string{"spec.changeSet[0].kind"}},
		{"empty-changeset", nil, func(o obj) {
			specOf(o)["changeSet"] = []obj{}
		}, []string{"spec.changeSet"}},
		{"changeset-33", nil, func(o obj) {
			entries := make([]obj, 33)
			for i := range entries {
				entries[i] = obj{"kind": "PatchDeployment", "parameters": []obj{}}
			}
			specOf(o)["changeSet"] = entries
		}, []string{"spec.changeSet"}},
		{"targetref-no-kind", nil, func(o obj) {
			delete(specOf(o)["targetRef"].(obj), "kind")
		}, []string{"spec.targetRef.kind"}},
		{"window-no-expiresat", nil, func(o obj) {
			specOf(o)["verificationWindow"] = obj{"notBefore": "2027-01-15T00:00:00Z"}
		}, []string{"spec.verificationWindow.expiresAt"}},
		{"window-reversed", nil, func(o obj) {
			specOf(o)["verificationWindow"] = obj{"notBefore": "2027-01-16T00:00:00Z", "expiresAt": "2027-01-15T00:00:00Z"}
		}, []string{"spec.verificationWindow"}},
		{"window-equal", nil, func(o obj) {
			specOf(o)["verificationWindow"] = obj{"notBefore": "2027-01-15T00:00:00Z", "expiresAt": "2027-01-15T00:00:00Z"}
		}, []string{"spec.verificationWindow"}},
		{"params-missing", nil, func(o obj) {
			specOf(o)["changeSet"] = []obj{{"kind": "PatchDeployment"}}
		}, []string{"spec.changeSet[0].parameters"}},
		// A2.3 mandatory surfaces and exactly-one-of discipline.
		{"proposaldigest-absent", nil, func(o obj) {
			delete(specOf(o), "proposalDigest")
		}, []string{"spec.proposalDigest"}},
		{"proposaldigest-upper", nil, func(o obj) {
			specOf(o)["proposalDigest"] = strings.ToUpper(hex64('a'))
		}, []string{"spec.proposalDigest"}},
		{"both-changeset-gitops", nil, func(o obj) {
			specOf(o)["gitopsRef"] = obj{"ref": "git://repo/path", "digest": hex64('8')}
		}, []string{"spec"}},
		{"neither-changeset-gitops", nil, func(o obj) {
			delete(specOf(o), "changeSet")
		}, []string{"spec"}},
		{"gitopsref-bad-digest", validPlanGitops, func(o obj) {
			specOf(o)["gitopsRef"].(obj)["digest"] = "nothex"
		}, []string{"spec.gitopsRef.digest"}},
		{"gitopsref-no-ref", validPlanGitops, func(o obj) {
			delete(specOf(o)["gitopsRef"].(obj), "ref")
		}, []string{"spec.gitopsRef.ref"}},
		{"rollback-absent", nil, func(o obj) {
			delete(specOf(o), "rollback")
		}, []string{"spec.rollback"}},
		{"rollback-both", nil, func(o obj) {
			specOf(o)["rollback"].(obj)["gitopsRef"] = obj{"ref": "git://repo/rollback", "digest": hex64('8')}
		}, []string{"spec.rollback"}},
		{"rollback-neither", nil, func(o obj) {
			specOf(o)["rollback"] = obj{}
		}, []string{"spec.rollback"}},
		{"healthguard-absent", nil, func(o obj) {
			delete(specOf(o), "healthGuard")
		}, []string{"spec.healthGuard"}},
		{"baseline-outside", nil, func(o obj) {
			specOf(o)["healthGuard"].(obj)["requiredBaselines"] = []string{"bogus-baseline"}
		}, []string{"spec.healthGuard.requiredBaselines[0]"}},
		{"baselines-empty", nil, func(o obj) {
			specOf(o)["healthGuard"].(obj)["requiredBaselines"] = []string{}
		}, []string{"spec.healthGuard.requiredBaselines"}},
		{"baselines-6", nil, func(o obj) {
			specOf(o)["healthGuard"].(obj)["requiredBaselines"] = []string{"service-health", "topology", "reachability", "telemetry-coverage", "kubernetes-baseline", "service-health"}
		}, []string{"spec.healthGuard.requiredBaselines"}},
		{"stabilization-absent", nil, func(o obj) {
			delete(specOf(o), "stabilizationSeconds")
		}, []string{"spec.stabilizationSeconds"}},
		{"stabilization-over", nil, func(o obj) {
			specOf(o)["stabilizationSeconds"] = 86401
		}, []string{"spec.stabilizationSeconds"}},
		{"ownership-resolution-outside", nil, func(o obj) {
			specOf(o)["ownershipAnalysis"] = []obj{{"path": "spec.x", "manager": "m", "resolution": "bogus"}}
		}, []string{"spec.ownershipAnalysis[0].resolution"}},
		{"ownership-33", nil, func(o obj) {
			entries := make([]obj, 33)
			for i := range entries {
				entries[i] = obj{"path": fmt.Sprintf("spec.p%d", i), "manager": "m", "resolution": "shared"}
			}
			specOf(o)["ownershipAnalysis"] = entries
		}, []string{"spec.ownershipAnalysis"}},
		{"criteria-absent", nil, func(o obj) {
			delete(specOf(o), "verificationCriteria")
		}, []string{"spec.verificationCriteria"}},
		{"criteria-no-findingref", nil, func(o obj) {
			delete(specOf(o)["verificationCriteria"].(obj), "findingRef")
		}, []string{"spec.verificationCriteria.findingRef"}},
		{"criteria-window-reversed", nil, func(o obj) {
			specOf(o)["verificationCriteria"].(obj)["window"] = obj{"notBefore": "2027-01-17T00:00:00Z", "expiresAt": "2027-01-16T00:00:00Z"}
		}, []string{"spec.verificationCriteria.window"}},
		{"deadline-oversize-fraction", nil, func(o obj) {
			specOf(o)["deadline"] = "2027-01-17T00:00:00.0000000000000001Z"
		}, []string{"spec.deadline"}},
		{"window-oversize-fraction", nil, func(o obj) {
			specOf(o)["verificationWindow"].(obj)["expiresAt"] = "2027-01-16T00:00:00.0000000000000001Z"
		}, []string{"spec.verificationWindow.expiresAt"}},
	}
	rejectRows(t, ordinary, admin, write, k, "create-reject", cases)

	// Gitops-form acceptance: the second change-material shape.
	{
		collection := collectionOf(k)
		object := validPlanGitops("rplan-gitops-accept")
		r := ordinary("POST", collection+strictQuery, jsonType, object)
		get := admin("GET", collection+"/rplan-gitops-accept", jsonType, nil)
		write(obj{"family": "accept", "kind": k.Kind, "variant": "gitops", "plural": k.Plural, "request": object, "response": r, "get": get})
		if r.Code != 201 {
			t.Errorf("accept gitops plan: HTTP %d: %v", r.Code, r.Body["message"])
		}
	}
}

func testPlanStatus(t *testing.T, admin, ordinary, statusWriter caller, write func(obj)) {
	t.Helper()
	collection := collectionOf(planKind())
	type statusCase struct {
		name   string
		status obj
		expect []string
	}
	cases := []statusCase{
		// remediationResult is the closed verification vocabulary,
		// separate from the lifecycle outcome.
		{"result-outside", obj{"phase": "Verifying", "remediationResult": "bogus"}, []string{"status.remediationResult"}},
		{"result-lowercase", obj{"phase": "Verifying", "remediationResult": "verified"}, []string{"status.remediationResult"}},
		{"result-needs-review", obj{"phase": "Verifying", "remediationResult": "NEEDS_REVIEW"}, nil},
		{"result-terminal-verified", obj{"phase": "Completed", "outcome": "Succeeded", "remediationResult": "VERIFIED"}, nil},
		{"evidence-refs-17", obj{"phase": "Verifying", "verificationEvidenceRefs": repeatStrings("ref", 17)}, []string{"status.verificationEvidenceRefs"}},
		{"evidence-ref-513", obj{"phase": "Verifying", "verificationEvidenceRefs": []string{strings.Repeat("r", 513)}}, []string{"status.verificationEvidenceRefs[0]"}},
	}
	for _, c := range cases {
		name := "rplan-stat-" + c.name
		object := validPlan(name)
		seed := admin("POST", collection+strictQuery, jsonType, object)
		if seed.Code != 201 {
			t.Fatalf("seed plan %s: HTTP %d: %v", name, seed.Code, seed.Body["message"])
		}
		request := cloneObj(seed.Body)
		request["status"] = c.status
		r := statusWriter("PUT", collection+"/"+name+"/status"+strictQuery, jsonType, request)
		get := admin("GET", collection+"/"+name, jsonType, nil)
		if c.expect == nil {
			write(obj{"family": "status-accept", "kind": "RemediationPlan", "plural": collection, "defect": c.name,
				"request": request, "before": seed.Body, "response": r, "get": get})
			if r.Code != 200 {
				t.Errorf("plan status %s: HTTP %d: %v", c.name, r.Code, r.Body["message"])
			}
			continue
		}
		rejectStatusWrite(t, "RemediationPlan", "remediationplans", c.name, c.expect, seed.Body, request, r, get, write)
	}
}

func repeatStrings(s string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s-%02d", s, i)
	}
	return out
}

func testEvidenceParity(t *testing.T, admin, ordinary, statusWriter caller, write func(obj)) {
	t.Helper()
	pb := pbKind()
	rejectRows(t, ordinary, admin, write, pb, "create-reject", []defectCase{
		{"digest-malformed", nil, func(o obj) {
			specOf(o)["manifest"].(obj)["digest"] = "not-hex"
		}, []string{"spec.manifest.digest"}},
		{"manifest-ref-513", nil, func(o obj) {
			specOf(o)["manifest"].(obj)["ref"] = strings.Repeat("r", 513)
		}, []string{"spec.manifest.ref"}},
	})
	eb := ebKind()
	rejectRows(t, ordinary, admin, write, eb, "create-reject", []defectCase{
		{"digest-malformed", nil, func(o obj) {
			specOf(o)["manifest"].(obj)["digest"] = "zz" + hex64('f')[:62]
		}, []string{"spec.manifest.digest"}},
		{"evidencerefs-65", nil, func(o obj) {
			specOf(o)["evidenceRefs"] = repeatStrings("evidence", 65)
		}, []string{"spec.evidenceRefs"}},
		{"bindingref-invalid", nil, func(o obj) {
			specOf(o)["bindingRef"] = "Invalid"
		}, []string{"spec.bindingRef"}},
		// A2.1 inline metadata surfaces.
		{"hash-sha-malformed", nil, func(o obj) {
			specOf(o)["hashes"] = []obj{{"ref": "x", "sha256": "nothex"}}
		}, []string{"spec.hashes[0].sha256"}},
		{"hash-ref-absent", nil, func(o obj) {
			specOf(o)["hashes"] = []obj{{"sha256": hex64('7')}}
		}, []string{"spec.hashes[0].ref"}},
		{"hashes-65", nil, func(o obj) {
			entries := make([]obj, 65)
			for i := range entries {
				entries[i] = obj{"ref": fmt.Sprintf("obj-%02d", i), "sha256": hex64('7')}
			}
			specOf(o)["hashes"] = entries
		}, []string{"spec.hashes"}},
		{"hash-duplicate-ref", nil, func(o obj) {
			specOf(o)["hashes"] = []obj{
				{"ref": "dup", "sha256": hex64('7')},
				{"ref": "dup", "sha256": hex64('6')},
			}
		}, []string{"spec.hashes[1]"}},
		{"schemaversions-17", nil, func(o obj) {
			entries := make([]obj, 17)
			for i := range entries {
				entries[i] = obj{"document": fmt.Sprintf("doc-%02d", i), "version": "v1"}
			}
			specOf(o)["schemaVersions"] = entries
		}, []string{"spec.schemaVersions"}},
		{"providerrefs-17", nil, func(o obj) {
			entries := make([]obj, 17)
			for i := range entries {
				entries[i] = obj{"source": "s", "environment": "e", "kind": "k", "nativeId": fmt.Sprintf("id-%02d", i)}
			}
			specOf(o)["providerRefs"] = entries
		}, []string{"spec.providerRefs"}},
		{"providerref-no-nativeid", nil, func(o obj) {
			specOf(o)["providerRefs"] = []obj{{"source": "s", "environment": "e", "kind": "k"}}
		}, []string{"spec.providerRefs[0].nativeId"}},
		{"retention-absent", nil, func(o obj) {
			delete(specOf(o), "retention")
		}, []string{"spec.retention"}},
		{"retention-days-zero", nil, func(o obj) {
			specOf(o)["retention"].(obj)["days"] = 0
		}, []string{"spec.retention.days"}},
		{"retention-days-3651", nil, func(o obj) {
			specOf(o)["retention"].(obj)["days"] = 3651
		}, []string{"spec.retention.days"}},
		{"retention-expiry-oversize", nil, func(o obj) {
			specOf(o)["retention"].(obj)["expiresAt"] = "2027-04-15T00:00:00.0000000000000001Z"
		}, []string{"spec.retention.expiresAt"}},
		{"redaction-absent", nil, func(o obj) {
			delete(specOf(o), "redaction")
		}, []string{"spec.redaction"}},
		{"redaction-state-outside", nil, func(o obj) {
			specOf(o)["redaction"].(obj)["state"] = "partially_redacted"
		}, []string{"spec.redaction.state"}},
		{"redaction-policyref-257", nil, func(o obj) {
			specOf(o)["redaction"].(obj)["policyRef"] = strings.Repeat("p", 257)
		}, []string{"spec.redaction.policyRef"}},
	})

	// Redaction state is mutable projection content: unredacted to redacted is accepted.
	{
		collection := collectionOf(eb)
		name := "eb-redact-transition"
		seed := admin("POST", collection+strictQuery, jsonType, eb.Factory(name))
		if seed.Code != 201 {
			t.Fatalf("redaction seed: HTTP %d: %v", seed.Code, seed.Body["message"])
		}
		request := cloneObj(seed.Body)
		specOf(request)["redaction"] = obj{"state": "redacted", "policyRef": "policy-default"}
		r := ordinary("PUT", collection+"/"+name+strictQuery, jsonType, request)
		write(obj{"family": "transition-accept", "kind": eb.Kind, "plural": eb.Plural, "defect": "redaction-transition",
			"request": request, "before": seed.Body, "response": r, "get": admin("GET", collection+"/"+name, jsonType, nil)})
		if r.Code != 200 {
			t.Errorf("redaction transition: HTTP %d: %v", r.Code, r.Body["message"])
		}
	}

	// Nine conditions rejected on the generated evidence CRD; oversize observedAt rejected.
	collection := collectionOf(eb)
	name := "eb-oversize-conditions"
	object := eb.Factory(name)
	seed := admin("POST", collection+strictQuery, jsonType, object)
	if seed.Code != 201 {
		t.Fatalf("evidence conditions seed: HTTP %d", seed.Code)
	}
	conditions := make([]obj, 9)
	for i := range conditions {
		conditions[i] = obj{"type": fmt.Sprintf("Condition%d", i), "status": "True", "reason": "Observed", "message": "observed", "lastTransitionTime": "2027-01-15T00:00:00Z"}
	}
	request := cloneObj(seed.Body)
	request["status"] = obj{"conditions": conditions}
	r := statusWriter("PUT", collection+"/"+name+"/status"+strictQuery, jsonType, request)
	get := admin("GET", collection+"/"+name, jsonType, nil)
	rejectStatusWrite(t, eb.Kind, eb.Plural, "9-conditions", []string{"status.conditions"}, seed.Body, request, r, get, write)

	name = "eb-observedat-oversize"
	seed = admin("POST", collection+strictQuery, jsonType, eb.Factory(name))
	if seed.Code != 201 {
		t.Fatalf("evidence observedAt seed: HTTP %d", seed.Code)
	}
	request = cloneObj(seed.Body)
	request["status"] = obj{"observedAt": "2027-01-15T00:00:00.0000000000000001Z"}
	r = statusWriter("PUT", collection+"/"+name+"/status"+strictQuery, jsonType, request)
	get = admin("GET", collection+"/"+name, jsonType, nil)
	rejectStatusWrite(t, eb.Kind, eb.Plural, "observedat-oversize", []string{"status.observedAt"}, seed.Body, request, r, get, write)
}

func testImmutabilityAndControl(t *testing.T, admin, ordinary, statusWriter caller, write func(obj)) {
	t.Helper()
	// transitionUpdate seeds the object, applies mutate, updates as ordinary and expects an
	// exactly attributed rejection with the stored object unchanged.
	transitionUpdate := func(k kindUnderTest, defect string, mutate func(obj), expect []string) {
		collection := collectionOf(k)
		name := k.Prefix + "-imut-" + defect
		seed := admin("POST", collection+strictQuery, jsonType, k.Factory(name))
		if seed.Code != 201 {
			t.Fatalf("immutable seed %s: HTTP %d: %v", name, seed.Code, seed.Body["message"])
		}
		request := cloneObj(seed.Body)
		mutate(request)
		r := ordinary("PUT", collection+"/"+name+strictQuery, jsonType, request)
		get := admin("GET", collection+"/"+name, jsonType, nil)
		rejectImmutable(t, k, defect, expect, seed.Body, request, r, get, write)
	}

	transitionUpdate(recipeKind(), "spec-any", func(o obj) {
		specOf(o)["cleanup"] = "changed"
	}, []string{"spec"})
	// Spec mutation touching an operations entry: object equality over the flat-parameter list.
	transitionUpdate(recipeKind(), "spec-operations", func(o obj) {
		v2 := validRecipeV2("x")
		specOf(o)["version"] = "validation-recipe/v2"
		specOf(o)["operations"] = specOf(v2)["operations"]
		specOf(o)["budgets"] = specOf(v2)["budgets"]
		specOf(o)["risk"] = "mutating_bounded"
		specOf(o)["cleanup"] = "rollback_full"
		delete(specOf(o), "trustedOperation")
	}, []string{"spec"})

	for _, field := range []string{"recipeRef", "recipeDigest", "planDigest"} {
		field := field
		transitionUpdate(runKind(), strings.ToLower(field), func(o obj) {
			specOf(o)[field] = map[string]string{
				"recipeRef": "other-recipe", "recipeDigest": hex64('c'), "planDigest": hex64('d'),
			}[field]
		}, []string{"spec." + field})
	}
	transitionUpdate(runKind(), "target", func(o obj) {
		specOf(o)["target"] = obj{"namespaces": []obj{{"name": "other"}}}
	}, []string{"spec.target"})

	transitionUpdate(planKind(), "targetref", func(o obj) {
		specOf(o)["targetRef"].(obj)["name"] = "other"
	}, []string{"spec.targetRef"})
	transitionUpdate(planKind(), "proposaldigest", func(o obj) {
		specOf(o)["proposalDigest"] = hex64('0')
	}, []string{"spec.proposalDigest"})
	transitionUpdate(planKind(), "changeset", func(o obj) {
		specOf(o)["changeSet"] = []obj{{"kind": "DeleteOwnedObject", "parameters": []obj{}}}
	}, []string{"spec"})
	transitionUpdate(planKind(), "changeset-remove", func(o obj) {
		specOf(o)["gitopsRef"] = obj{"ref": "git://repo/path", "digest": hex64('8')}
		delete(specOf(o), "changeSet")
	}, []string{"spec"})

	transitionUpdate(approvalKind(), "receipt", func(o obj) {
		specOf(o)["receipt"] = "changed.changed.changed"
	}, []string{"spec.receipt"})

	transitionUpdate(nonceKind(), "spec-any", func(o obj) {
		specOf(o)["issuer"] = "changed-issuer"
	}, []string{"spec"})

	// Evidence CEL immutability parity.
	transitionUpdate(pbKind(), "owner", func(o obj) { specOf(o)["owner"] = "changed" }, []string{"spec.owner"})
	transitionUpdate(pbKind(), "provider", func(o obj) { specOf(o)["provider"] = "changed" }, []string{"spec.provider"})
	transitionUpdate(pbKind(), "source", func(o obj) { specOf(o)["source"] = "changed" }, []string{"spec.source"})
	transitionUpdate(ebKind(), "bindingref", func(o obj) { specOf(o)["bindingRef"] = "changed" }, []string{"spec.bindingRef"})

	// approvalRef set-once for run and plan: attach accepted, change and removal rejected.
	for _, k := range []kindUnderTest{runKind(), planKind()} {
		collection := collectionOf(k)
		name := k.Prefix + "-setonce"
		seed := admin("POST", collection+strictQuery, jsonType, k.Factory(name))
		if seed.Code != 201 {
			t.Fatalf("set-once seed %s: HTTP %d: %v", name, seed.Code, seed.Body["message"])
		}
		attach := cloneObj(seed.Body)
		specOf(attach)["approvalRef"] = "appr-one"
		r := ordinary("PUT", collection+"/"+name+strictQuery, jsonType, attach)
		write(obj{"family": "transition-accept", "kind": k.Kind, "plural": k.Plural, "defect": "approvalref-attach",
			"request": attach, "before": seed.Body, "response": r, "get": admin("GET", collection+"/"+name, jsonType, nil)})
		if r.Code != 200 {
			t.Errorf("%s approvalRef attach: HTTP %d: %v", k.Kind, r.Code, r.Body["message"])
			continue
		}
		for _, step := range []struct {
			name   string
			mutate func(obj)
		}{
			{"change", func(o obj) { specOf(o)["approvalRef"] = "appr-two" }},
			{"remove", func(o obj) { delete(specOf(o), "approvalRef") }},
		} {
			request := cloneObj(r.Body)
			step.mutate(request)
			r2 := ordinary("PUT", collection+"/"+name+strictQuery, jsonType, request)
			get := admin("GET", collection+"/"+name, jsonType, nil)
			rejectImmutable(t, k, "approvalref-"+step.name, []string{"spec"}, r.Body, request, r2, get, write)
		}
	}

	// cancel monotone and suspend freely mutable.
	for _, k := range []kindUnderTest{runKind(), planKind()} {
		collection := collectionOf(k)
		name := k.Prefix + "-monotone"
		object := k.Factory(name)
		specOf(object)["cancel"] = true
		seed := admin("POST", collection+strictQuery, jsonType, object)
		if seed.Code != 201 {
			t.Fatalf("monotone seed %s: HTTP %d: %v", name, seed.Code, seed.Body["message"])
		}
		for _, step := range []struct {
			name   string
			mutate func(obj)
		}{
			{"cancel-false", func(o obj) { specOf(o)["cancel"] = false }},
			{"cancel-remove", func(o obj) { delete(specOf(o), "cancel") }},
		} {
			request := cloneObj(seed.Body)
			step.mutate(request)
			r := ordinary("PUT", collection+"/"+name+strictQuery, jsonType, request)
			get := admin("GET", collection+"/"+name, jsonType, nil)
			rejectImmutable(t, k, step.name, []string{"spec"}, seed.Body, request, r, get, write)
		}
	}
	{
		collection := collectionOf(runKind())
		name := "run-suspend-flip"
		seed := admin("POST", collection+strictQuery, jsonType, validRun(name))
		if seed.Code != 201 {
			t.Fatalf("suspend seed: HTTP %d", seed.Code)
		}
		request := cloneObj(seed.Body)
		specOf(request)["suspend"] = true
		r := ordinary("PUT", collection+"/"+name+strictQuery, jsonType, request)
		write(obj{"family": "transition-accept", "kind": "ValidationRun", "plural": k(runKind()), "defect": "suspend-set",
			"request": request, "before": seed.Body, "response": r, "get": admin("GET", collection+"/"+name, jsonType, nil)})
		if r.Code != 200 {
			t.Errorf("suspend set: HTTP %d", r.Code)
		}
		if r.Code == 200 {
			request2 := cloneObj(r.Body)
			specOf(request2)["suspend"] = false
			r2 := ordinary("PUT", collection+"/"+name+strictQuery, jsonType, request2)
			write(obj{"family": "transition-accept", "kind": "ValidationRun", "plural": k(runKind()), "defect": "suspend-clear",
				"request": request2, "before": r.Body, "response": r2, "get": admin("GET", collection+"/"+name, jsonType, nil)})
			if r2.Code != 200 {
				t.Errorf("suspend clear: HTTP %d", r2.Code)
			}
		}
	}
}

func testUnknownFields(t *testing.T, admin, ordinary, statusWriter caller, write func(obj)) {
	t.Helper()
	// One undeclared spec field per kind under strict validation: rejected naming the field,
	// nothing stored. Strict-decoding failures are 400s whose message carries the quoted
	// field path; there is no structured attribution for them (measured), so this family
	// asserts the exact strict-decoding message shape rather than causes.
	for _, k := range kindsUnderTest() {
		collection := collectionOf(k)
		name := k.Prefix + "-unknown"
		object := k.Factory(name)
		specOf(object)["undeclared"] = "probe"
		r := ordinary("POST", collection+strictQuery, jsonType, object)
		get := admin("GET", collection+"/"+name, jsonType, nil)
		write(obj{"family": "unknown-field", "kind": k.Kind, "plural": k.Plural,
			"request": object, "response": r, "get": get})
		msg := fmt.Sprint(r.Body["message"])
		if r.Code != 400 && r.Code != 422 || !strings.Contains(msg, `unknown field "spec.undeclared"`) || get.Code != 404 {
			t.Errorf("%s unknown spec field: HTTP %d get=%d message=%v", k.Kind, r.Code, get.Code, r.Body["message"])
		}
	}
	// Undeclared fields inside flat-parameter entries are strict-decoding failures too,
	// proving no free-form content survives anywhere in the successor shape.
	{
		collection := collectionOf(recipeKind())
		object := validRecipeV2("rc1-param-entry-unknown")
		specOf(object)["operations"] = []obj{{
			"type":       "mutate_deployment",
			"parameters": []obj{{"name": "k", "value": "v", "nested": obj{"free": "form"}}},
		}}
		r := ordinary("POST", collection+strictQuery, jsonType, object)
		get := admin("GET", collection+"/rc1-param-entry-unknown", jsonType, nil)
		write(obj{"family": "unknown-field", "kind": "ValidationRecipe", "plural": k(recipeKind()), "variant": "param-entry",
			"request": object, "response": r, "get": get})
		msg := fmt.Sprint(r.Body["message"])
		if r.Code != 400 && r.Code != 422 || !strings.Contains(msg, "nested") || get.Code != 404 {
			t.Errorf("parameter entry unknown field: HTTP %d get=%d message=%v", r.Code, get.Code, r.Body["message"])
		}
	}
	// An undeclared status field on the status subresource is rejected the same way.
	{
		collection := collectionOf(runKind())
		name := "run-unknown-status"
		seed := seedRun(t, admin, write, name)
		request := cloneObj(seed)
		request["status"] = obj{"phase": "Executing", "undeclared": "probe"}
		r := statusWriter("PUT", collection+"/"+name+"/status"+strictQuery, jsonType, request)
		get := admin("GET", collection+"/"+name, jsonType, nil)
		write(obj{"family": "unknown-field", "kind": "ValidationRun", "plural": k(runKind()), "subresource": "status",
			"request": request, "before": seed, "response": r, "get": get})
		msg := fmt.Sprint(r.Body["message"])
		if r.Code != 400 && r.Code != 422 || !strings.Contains(msg, "undeclared") {
			t.Errorf("unknown status field: HTTP %d message=%v", r.Code, r.Body["message"])
		}
	}
	// A bogus key inside a receipt is the same strict-decoding failure class on the status
	// subresource, with the exact quoted path in the message.
	{
		collection := collectionOf(runKind())
		name := "run-receipt-bogus-key"
		seed := seedRun(t, admin, write, name)
		request := cloneObj(seed)
		request["status"] = obj{"phase": "Executing", "receipts": []obj{mergeObj(validReceipt(), obj{"bogus": "x"})}}
		r := statusWriter("PUT", collection+"/"+name+"/status"+strictQuery, jsonType, request)
		get := admin("GET", collection+"/"+name, jsonType, nil)
		write(obj{"family": "unknown-field", "kind": "ValidationRun", "plural": k(runKind()), "subresource": "status", "variant": "receipt-key",
			"request": request, "before": seed, "response": r, "get": get})
		msg := fmt.Sprint(r.Body["message"])
		if r.Code != 400 || !strings.Contains(msg, `unknown field "status.receipts[0].bogus"`) {
			t.Errorf("receipt bogus key: HTTP %d message=%v", r.Code, r.Body["message"])
		}
	}
	// A4 superseded shapes are undeclared fields under strict admission: the flat
	// spec.target.workloads list and the namespace member inside a workload entry (the
	// containing namespace entry is now the binding).
	{
		collection := collectionOf(runKind())
		object := validRun("run-flat-workloads")
		specOf(object)["target"].(obj)["workloads"] = []obj{{
			"namespace": "unguard", "kind": "Deployment", "name": "adservice",
			"uid": "1b6c8d2e-4f5a-4b6c-9d7e-0f1a2b3c4d5e",
		}}
		r := ordinary("POST", collection+strictQuery, jsonType, object)
		get := admin("GET", collection+"/run-flat-workloads", jsonType, nil)
		write(obj{"family": "unknown-field", "kind": "ValidationRun", "plural": k(runKind()), "variant": "flat-workloads",
			"request": object, "response": r, "get": get})
		msg := fmt.Sprint(r.Body["message"])
		if r.Code != 400 && r.Code != 422 || !strings.Contains(msg, `unknown field "spec.target.workloads"`) || get.Code != 404 {
			t.Errorf("flat target.workloads strict rejection: HTTP %d get=%d message=%v", r.Code, get.Code, r.Body["message"])
		}
	}
	{
		collection := collectionOf(runKind())
		object := validRun("run-workload-namespace")
		firstWorkload(object)["namespace"] = "unguard"
		r := ordinary("POST", collection+strictQuery, jsonType, object)
		get := admin("GET", collection+"/run-workload-namespace", jsonType, nil)
		write(obj{"family": "unknown-field", "kind": "ValidationRun", "plural": k(runKind()), "variant": "workload-namespace",
			"request": object, "response": r, "get": get})
		msg := fmt.Sprint(r.Body["message"])
		if r.Code != 400 && r.Code != 422 || !strings.Contains(msg, `unknown field "spec.target.namespaces[0].workloads[0].namespace"`) || get.Code != 404 {
			t.Errorf("workload namespace strict rejection: HTTP %d get=%d message=%v", r.Code, get.Code, r.Body["message"])
		}
	}
	// Positive control: multi-entry flat parameters accepted, the successor shape's working form.
	{
		collection := collectionOf(recipeKind())
		object := validRecipeV2("rc1-params-flat")
		specOf(object)["operations"] = []obj{{
			"type": "mutate_deployment",
			"parameters": []obj{
				{"name": "container", "value": "adservice"},
				{"name": "replicas", "value": "3"},
				{"name": "patch.json", "value": `{"op":"replace","path":"/spec/replicas","value":3}`},
			},
		}}
		r := ordinary("POST", collection+strictQuery, jsonType, object)
		get := admin("GET", collection+"/rc1-params-flat", jsonType, nil)
		write(obj{"family": "accept", "kind": "ValidationRecipe", "variant": "params-flat", "plural": k(recipeKind()),
			"request": object, "response": r, "get": get})
		if r.Code != 201 {
			t.Errorf("flat parameters accept: HTTP %d: %v", r.Code, r.Body["message"])
		}
	}
}

func testNonceScope(t *testing.T, admin, ordinary caller, write func(obj)) {
	t.Helper()
	// ApprovalNonce is cluster-scoped: the namespaced collection URL does not exist.
	object := validNonceConsumed("apnc-scope-probe")
	r := ordinary("POST", "/apis/validation.kimera.dev/v1alpha1/namespaces/"+namespace+"/approvalnonces"+strictQuery, jsonType, object)
	write(obj{"family": "scope", "kind": "ApprovalNonce", "request": object, "response": r})
	if r.Code == 201 {
		t.Errorf("namespaced write of cluster-scoped ApprovalNonce accepted: HTTP %d", r.Code)
	}
	// ValidationRecipe is cluster-scoped the same way.
	recipe := validRecipeV1("rc1-scope-probe")
	r2 := ordinary("POST", "/apis/validation.kimera.dev/v1alpha1/namespaces/"+namespace+"/validationrecipes"+strictQuery, jsonType, recipe)
	write(obj{"family": "scope", "kind": "ValidationRecipe", "request": recipe, "response": r2})
	if r2.Code == 201 {
		t.Errorf("namespaced write of cluster-scoped ValidationRecipe accepted: HTTP %d", r2.Code)
	}
}

func testStatusSize(t *testing.T, admin, ordinary, statusWriter caller, write func(obj)) {
	t.Helper()
	// Worst-case permitted status: 64 maximal receipts plus 8 maximal conditions. The measured
	// serialized size is the CRD-level input to the reconciler's 256 KiB budget.
	collection := collectionOf(runKind())
	name := "run-size-maximal"
	seed := seedRun(t, admin, write, name)
	receipts := make([]obj, 64)
	for i := range receipts {
		receipts[i] = obj{
			"operation_id": distinctUUID(i),
			"run_id":       uuidB,
			"state":        "cleanup-verified",
			"target_uid":   strings.Repeat("t", 255),
			"digest":       strings.Repeat("d", 128),
			"result":       strings.Repeat("r", 255),
			"bundle_ref":   strings.Repeat("b", 512),
		}
	}
	conditions := make([]obj, 8)
	for i := range conditions {
		conditions[i] = obj{
			"type":               fmt.Sprintf("Condition%d", i),
			"status":             "True",
			"reason":             strings.Repeat("R", 128),
			"message":            strings.Repeat("m", 2048),
			"lastTransitionTime": "2027-01-15T00:00:00.123456789Z",
		}
	}
	status := obj{
		"phase":                  "CleanupVerified",
		"fixedCompletionOutcome": "Succeeded",
		"observedGeneration":     1,
		"conditions":             conditions,
		"receipts":               receipts,
	}
	request := cloneObj(seed)
	request["status"] = status
	r := statusWriter("PUT", collection+"/"+name+"/status"+strictQuery, jsonType, request)
	get := admin("GET", collection+"/"+name, jsonType, nil)
	measurement := 0
	if get.Code == 200 {
		if encoded, err := json.Marshal(get.Body["status"]); err == nil {
			measurement = len(encoded)
		}
	}
	write(obj{"family": "size", "kind": "ValidationRun", "plural": k(runKind()), "statusBytes": measurement,
		"request": obj{"receiptCount": 64, "conditionCount": 8}, "response": r, "get": get})
	if r.Code != 200 {
		t.Errorf("maximal status write: HTTP %d: %v", r.Code, r.Body["message"])
	}
	if measurement == 0 {
		t.Errorf("status size measurement missing")
	} else {
		t.Logf("maximal serialized status: %d bytes", measurement)
	}
}

func testExamples(t *testing.T, admin caller, write func(obj), root string) {
	t.Helper()
	examples := []struct {
		file    string
		group   string
		plural  string
		cluster bool
		name    string
	}{
		{"validationrecipe-v1.yaml", "validation.kimera.dev", "validationrecipes", true, "assess-namespace-read-only"},
		{"validationrecipe-v2.yaml", "validation.kimera.dev", "validationrecipes", true, "assess-namespace-baseline"},
		{"validationrecipe-limits.yaml", "validation.kimera.dev", "validationrecipes", true, "assess-namespace-limits"},
		{"validationrecipe-hostns.yaml", "validation.kimera.dev", "validationrecipes", true, "assess-namespace-hostns"},
		{"validationrecipe-privileged-container.yaml", "validation.kimera.dev", "validationrecipes", true, "assess-namespace-privileged-container"},
		{"validationrecipe-dangerous-capabilities.yaml", "validation.kimera.dev", "validationrecipes", true, "assess-namespace-dangerous-capabilities"},
		{"validationrecipe-networkpolicy.yaml", "validation.kimera.dev", "validationrecipes", true, "assess-namespace-networkpolicy-inventory"},
		{"validationrun.yaml", "validation.kimera.dev", "validationruns", false, "run-unguard-baseline"},
		{"validationapproval.yaml", "validation.kimera.dev", "validationapprovals", false, "appr-9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"},
		{"approvalnonce.yaml", "validation.kimera.dev", "approvalnonces", true, "nonce-e7bc5b9860cef1b9a50093fdd8f93ea87bb9c0a836f4c5a32ee08bc59f31d601"},
		{"remediationplan.yaml", "remediation.kimera.dev", "remediationplans", false, "rplan-unguard-network"},
		{"providerbinding.yaml", "evidence.kimera.dev", "providerbindings", false, "dynatrace-production"},
		{"evidencebundle.yaml", "evidence.kimera.dev", "evidencebundles", false, "bundle-unguard-assessment"},
	}
	for _, example := range examples {
		data, err := os.ReadFile(filepath.Join(root, "controller", "config", "samples", example.file))
		check(t, err)
		var request obj
		check(t, yaml.Unmarshal(data, &request))
		base := "/apis/" + example.group + "/v1alpha1"
		collection := base + "/" + example.plural
		if !example.cluster {
			collection = base + "/namespaces/" + namespace + "/" + example.plural
		}
		r := admin("POST", collection+strictQuery, jsonType, request)
		get := admin("GET", collection+"/"+example.name, jsonType, nil)
		write(obj{"family": "example", "file": example.file, "kind": request["kind"], "request": request, "response": r, "get": get})
		if r.Code != 201 || get.Code != 200 {
			t.Errorf("example %s: POST %d GET %d: %v", example.file, r.Code, get.Code, r.Body["message"])
		}
	}
}
