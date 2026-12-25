//go:build envtest

package v1alpha1_test

import (
	"testing"

	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
)

func validRun(name string) obj {
	return obj{
		"apiVersion": "validation.kimera.dev/v1alpha1",
		"kind":       "ValidationRun",
		"metadata":   obj{"name": name, "namespace": "default"},
		"spec": obj{
			"recipeRef":    "recipe-one",
			"recipeDigest": testenv.Hex64('a'),
			"planDigest":   testenv.Hex64('b'),
			"target":       obj{"namespaces": []obj{{"name": "unguard"}}},
			"deadline":     "2027-06-01T00:00:00Z",
		},
	}
}

func runCollection() string {
	return "/apis/validation.kimera.dev/v1alpha1/namespaces/default/validationruns"
}

func writeRunStatus(t *testing.T, call testenv.Caller, created obj, status obj) testenv.Reply {
	t.Helper()
	object := testenv.CloneObj(created)
	object["status"] = status
	return call("PUT", runCollection()+"/"+objectName(created)+"/status", jsonType, object)
}

func expectAccepted(t *testing.T, reply testenv.Reply, dimension string) obj {
	t.Helper()
	if reply.Code != 200 {
		t.Fatalf("%s was rejected: code %d body %v", dimension, reply.Code, reply.Body)
	}
	return reply.Body
}

func consistentCleanupFailure() obj {
	return obj{"class": "observation-undetermined", "reason": "operation-output-unjournaled"}
}

func TestValidationRunTerminalFacts(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			_, call := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			collection := runCollection()

			t.Run("terminal-cause-write-once", func(t *testing.T) {
				created := createObject(t, call, collection, validRun("run-cause-write-once"))
				current := expectAccepted(t, writeRunStatus(t, call, created, obj{
					"phase":         "Executing",
					"terminalCause": "execution-failure",
				}), "initial terminalCause write")
				expectRejected(t, writeRunStatus(t, call, current, obj{
					"phase":         "Executing",
					"terminalCause": "validation-failure",
				}), "terminalCause replacement")
				expectAccepted(t, writeRunStatus(t, call, current, obj{
					"phase":         "Executing",
					"terminalCause": "execution-failure",
				}), "terminalCause same-value rewrite")
				cleared := testenv.CloneObj(current)
				cleared["status"] = obj{"phase": "Executing"}
				expectRejected(t, call("PUT", collection+"/"+objectName(created)+"/status", jsonType, cleared), "terminalCause removal")
			})

			t.Run("terminal-cause-vocabulary", func(t *testing.T) {
				created := createObject(t, call, collection, validRun("run-cause-vocabulary"))
				expectRejected(t, writeRunStatus(t, call, created, obj{
					"phase":         "Executing",
					"terminalCause": "operator-error",
				}), "terminalCause outside the closed vocabulary")
				for _, token := range []string{"validation-failure", "approval-denial", "preparation-failure", "budget-failure", "execution-failure"} {
					run := createObject(t, call, collection, validRun("run-cause-"+token))
					expectAccepted(t, writeRunStatus(t, call, run, obj{
						"phase":         "Executing",
						"terminalCause": token,
					}), "terminalCause token "+token)
				}
			})

			t.Run("fixed-outcome-write-once-with-mrr-exception", func(t *testing.T) {
				created := createObject(t, call, collection, validRun("run-fixed-outcome"))
				current := expectAccepted(t, writeRunStatus(t, call, created, obj{
					"phase":                  "CleanupVerified",
					"fixedCompletionOutcome": "Succeeded",
				}), "CleanupVerified first proof write")
				expectRejected(t, writeRunStatus(t, call, current, obj{
					"phase":                  "CleanupVerified",
					"fixedCompletionOutcome": "Failed",
				}), "fixedCompletionOutcome ordinary replacement")
				current = expectAccepted(t, writeRunStatus(t, call, current, obj{
					"phase":                  "ManualRecoveryRequired",
					"fixedCompletionOutcome": "CleanupFailed",
					"terminalCause":          "execution-failure",
					"cleanupFailure":         consistentCleanupFailure(),
				}), "ManualRecoveryRequired CleanupFailed replacement exception")
				expectRejected(t, writeRunStatus(t, call, current, obj{
					"phase":                  "ManualRecoveryRequired",
					"fixedCompletionOutcome": "Succeeded",
					"terminalCause":          "execution-failure",
					"cleanupFailure":         consistentCleanupFailure(),
				}), "post-MRR replacement back to an ordinary outcome")
			})

			t.Run("phase-presence-requirements", func(t *testing.T) {
				noOutcome := createObject(t, call, collection, validRun("run-presence-outcome"))
				expectRejected(t, writeRunStatus(t, call, noOutcome, obj{"phase": "CleanupVerified"}), "CleanupVerified without fixedCompletionOutcome")
				completedBare := createObject(t, call, collection, validRun("run-presence-completed"))
				expectRejected(t, writeRunStatus(t, call, completedBare, obj{"phase": "Completed", "outcome": "Succeeded"}), "Completed without fixedCompletionOutcome")
				mrrBare := createObject(t, call, collection, validRun("run-presence-mrr-cause"))
				expectRejected(t, writeRunStatus(t, call, mrrBare, obj{
					"phase":                  "ManualRecoveryRequired",
					"fixedCompletionOutcome": "CleanupFailed",
					"cleanupFailure":         consistentCleanupFailure(),
				}), "ManualRecoveryRequired without terminalCause")
				mrrNoFact := createObject(t, call, collection, validRun("run-presence-mrr-fact"))
				expectRejected(t, writeRunStatus(t, call, mrrNoFact, obj{
					"phase":                  "ManualRecoveryRequired",
					"fixedCompletionOutcome": "CleanupFailed",
					"terminalCause":          "execution-failure",
				}), "ManualRecoveryRequired without cleanupFailure")
				mrrFull := createObject(t, call, collection, validRun("run-presence-mrr-full"))
				expectAccepted(t, writeRunStatus(t, call, mrrFull, obj{
					"phase":                  "ManualRecoveryRequired",
					"fixedCompletionOutcome": "CleanupFailed",
					"terminalCause":          "execution-failure",
					"cleanupFailure":         consistentCleanupFailure(),
				}), "ManualRecoveryRequired with every terminal fact")
			})

			t.Run("completed-outcome-equality", func(t *testing.T) {
				created := createObject(t, call, collection, validRun("run-completed-equality"))
				expectRejected(t, writeRunStatus(t, call, created, obj{
					"phase":                  "Completed",
					"outcome":                "Failed",
					"fixedCompletionOutcome": "Succeeded",
				}), "Completed with outcome diverging from fixedCompletionOutcome")
				expectAccepted(t, writeRunStatus(t, call, created, obj{
					"phase":                  "Completed",
					"outcome":                "Succeeded",
					"fixedCompletionOutcome": "Succeeded",
				}), "Completed with equal outcome and fixedCompletionOutcome")
			})

			t.Run("cleanup-failure-vocabulary-and-class-consistency", func(t *testing.T) {
				badReason := createObject(t, call, collection, validRun("run-cf-bad-reason"))
				expectRejected(t, writeRunStatus(t, call, badReason, obj{
					"phase":          "Executing",
					"cleanupFailure": obj{"class": "observation-undetermined", "reason": "made-up-reason"},
				}), "cleanupFailure reason outside the closed vocabulary")
				badClass := createObject(t, call, collection, validRun("run-cf-bad-class"))
				expectRejected(t, writeRunStatus(t, call, badClass, obj{
					"phase":          "Executing",
					"cleanupFailure": obj{"class": "operator-mistake", "reason": "operation-output-unjournaled"},
				}), "cleanupFailure class outside the closed vocabulary")
				inconsistent := createObject(t, call, collection, validRun("run-cf-inconsistent"))
				expectRejected(t, writeRunStatus(t, call, inconsistent, obj{
					"phase":          "Executing",
					"cleanupFailure": obj{"class": "foreign-replacement", "reason": "cleanup-prepare-definite"},
				}), "cleanupFailure class inconsistent with reason")
				inconsistentObserved := createObject(t, call, collection, validRun("run-cf-inconsistent-obs"))
				expectRejected(t, writeRunStatus(t, call, inconsistentObserved, obj{
					"phase":          "Executing",
					"cleanupFailure": obj{"class": "observation-undetermined", "reason": "post-cleanup-residue"},
				}), "cleanupFailure observation-undetermined with a verification-incomplete reason")
				consistent := createObject(t, call, collection, validRun("run-cf-consistent"))
				current := expectAccepted(t, writeRunStatus(t, call, consistent, obj{
					"phase":          "Executing",
					"cleanupFailure": consistentCleanupFailure(),
				}), "consistent cleanupFailure pair")
				expectRejected(t, writeRunStatus(t, call, current, obj{
					"phase":          "Executing",
					"cleanupFailure": obj{"class": "verification-incomplete", "reason": "post-cleanup-residue"},
				}), "cleanupFailure replacement after first write")
				missingMember := createObject(t, call, collection, validRun("run-cf-missing-member"))
				expectRejected(t, writeRunStatus(t, call, missingMember, obj{
					"phase":          "Executing",
					"cleanupFailure": obj{"class": "observation-undetermined"},
				}), "cleanupFailure missing required reason member")
			})

			t.Run("outcome-only-when-completed", func(t *testing.T) {
				created := createObject(t, call, collection, validRun("run-outcome-phase"))
				expectRejected(t, writeRunStatus(t, call, created, obj{
					"phase":   "Executing",
					"outcome": "Failed",
				}), "outcome present while phase is not Completed")
			})
		})
	}
}
