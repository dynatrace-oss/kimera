//go:build envtest

package v1alpha1_test

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
)

type obj = testenv.Obj

const (
	jsonType    = "application/json"
	strictQuery = "?fieldValidation=Strict"
	testUUID    = "1b6c8d2e-4f5a-4b6c-9d7e-0f1a2b3c4d5e"
	testUUID2   = "2b6c8d2e-4f5a-4b6c-9d7e-0f1a2b3c4d5e"
	testUUID3   = "3b6c8d2e-4f5a-4b6c-9d7e-0f1a2b3c4d5e"
)

func validationCollection(plural string) string {
	return "/apis/validation.kimera.dev/v1alpha1/" + plural
}

func objectName(object obj) string {
	metadata, _ := object["metadata"].(map[string]any)
	name, _ := metadata["name"].(string)
	return name
}

func createObject(t *testing.T, call testenv.Caller, collection string, object obj) obj {
	t.Helper()
	reply := call("POST", collection, jsonType, object)
	if reply.Code != 201 {
		t.Fatalf("create %s: code %d body %v", collection, reply.Code, reply.Body)
	}
	return reply.Body
}

func replaceObject(t *testing.T, call testenv.Caller, collection string, object obj) testenv.Reply {
	t.Helper()
	return call("PUT", collection+"/"+objectName(object), jsonType, object)
}

func expectRejected(t *testing.T, reply testenv.Reply, dimension string) {
	t.Helper()
	if reply.Code != 400 && reply.Code != 422 {
		t.Fatalf("%s was not rejected: code %d body %v", dimension, reply.Code, reply.Body)
	}
}

func mutateSpec(object obj, mutate func(map[string]any)) obj {
	out := testenv.CloneObj(object)
	spec, _ := out["spec"].(map[string]any)
	mutate(spec)
	return out
}

func validEmergencyControl(name string) obj {
	return obj{
		"apiVersion": "validation.kimera.dev/v1alpha1",
		"kind":       "EmergencyControl",
		"metadata":   obj{"name": name},
		"spec":       obj{"globalSuspend": false},
	}
}

func validWorkloadQuarantine(name string) obj {
	return obj{
		"apiVersion": "validation.kimera.dev/v1alpha1",
		"kind":       "TargetQuarantine",
		"metadata": obj{
			"name": name,
			"labels": obj{
				"kimera.dev/quarantine-target":        "w",
				"kimera.dev/quarantine-namespace-uid": testUUID2,
			},
		},
		"spec": obj{
			"target": obj{"workload": obj{
				"kind":         "Deployment",
				"name":         "adservice",
				"uid":          testUUID,
				"namespace":    "unguard",
				"namespaceUid": testUUID2,
			}},
			"runRef":       obj{"name": "stuck-run", "uid": testUUID3},
			"failureClass": "precondition-mismatch",
			"reason":       "cleanup precondition mismatch",
		},
	}
}

func validNamespaceQuarantine(name string) obj {
	object := validWorkloadQuarantine(name)
	spec := object["spec"].(map[string]any)
	spec["target"] = obj{"namespace": obj{"name": "unguard", "uid": testUUID2}}
	metadata := object["metadata"].(map[string]any)
	metadata["labels"] = obj{"kimera.dev/quarantine-target": "ns"}
	return object
}

func validRecoveryRecord(name string) obj {
	return obj{
		"apiVersion": "validation.kimera.dev/v1alpha1",
		"kind":       "RunRecoveryRecord",
		"metadata":   obj{"name": name},
		"spec": obj{
			"runRef":        obj{"name": "stuck-run", "uid": testUUID3, "namespace": "kimera-system"},
			"actor":         "kubernetes-admin",
			"reason":        "manual recovery evidence recorded",
			"recoverySteps": []string{"removed the foreign executor object", "verified the target state independently"},
		},
	}
}

func TestEmergencyControlAPIShape(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			_, call := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			collection := validationCollection("emergencycontrols")
			created := createObject(t, call, collection, validEmergencyControl("global"))

			updated := mutateSpec(created, func(spec map[string]any) { spec["globalSuspend"] = true })
			reply := replaceObject(t, call, collection, updated)
			if reply.Code != 200 {
				t.Fatalf("globalSuspend control update rejected: code %d body %v", reply.Code, reply.Body)
			}

			unknown := validEmergencyControl("unknown-field")
			spec := unknown["spec"].(map[string]any)
			spec["unexpected"] = "value"
			expectRejected(t, call("POST", collection+strictQuery, jsonType, unknown), "EmergencyControl unknown field")

			badType := validEmergencyControl("bad-type")
			spec = badType["spec"].(map[string]any)
			spec["globalSuspend"] = "true"
			expectRejected(t, call("POST", collection, jsonType, badType), "EmergencyControl wrong boolean type")

			statusObject := testenv.CloneObj(reply.Body)
			statusObject["status"] = obj{"observedGeneration": 1}
			statusReply := call("PUT", collection+"/global/status", jsonType, statusObject)
			if statusReply.Code != 200 {
				t.Fatalf("EmergencyControl status subresource missing or rejected: code %d body %v", statusReply.Code, statusReply.Body)
			}
		})
	}
}

func TestTargetQuarantineAPIShape(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			_, call := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			collection := validationCollection("targetquarantines")
			created := createObject(t, call, collection, validWorkloadQuarantine("tq-w-"+testUUID))
			createObject(t, call, collection, validNamespaceQuarantine("tq-ns-"+testUUID2))

			edited := mutateSpec(created, func(spec map[string]any) { spec["reason"] = "edited evidence" })
			expectRejected(t, replaceObject(t, call, collection, edited), "TargetQuarantine spec mutation")

			noTarget := validWorkloadQuarantine("tq-none")
			spec := noTarget["spec"].(map[string]any)
			delete(spec, "target")
			expectRejected(t, call("POST", collection, jsonType, noTarget), "TargetQuarantine without target")

			bothTargets := validWorkloadQuarantine("tq-both")
			spec = bothTargets["spec"].(map[string]any)
			target := spec["target"].(map[string]any)
			target["namespace"] = obj{"name": "unguard", "uid": testUUID2}
			expectRejected(t, call("POST", collection, jsonType, bothTargets), "TargetQuarantine with both target forms")

			badClass := validWorkloadQuarantine("tq-bad-class")
			spec = badClass["spec"].(map[string]any)
			spec["failureClass"] = "unknown-failure"
			expectRejected(t, call("POST", collection, jsonType, badClass), "TargetQuarantine failureClass vocabulary")

			badUID := validWorkloadQuarantine("tq-bad-uid")
			spec = badUID["spec"].(map[string]any)
			workload := spec["target"].(map[string]any)["workload"].(map[string]any)
			workload["uid"] = "not-a-uuid"
			expectRejected(t, call("POST", collection, jsonType, badUID), "TargetQuarantine workload uid shape")

			unknown := validWorkloadQuarantine("tq-unknown")
			spec = unknown["spec"].(map[string]any)
			spec["unexpected"] = "value"
			expectRejected(t, call("POST", collection+strictQuery, jsonType, unknown), "TargetQuarantine unknown field")

			statusObject := testenv.CloneObj(created)
			statusObject["status"] = obj{"observedGeneration": 1}
			statusReply := call("PUT", collection+"/"+objectName(created)+"/status", jsonType, statusObject)
			if statusReply.Code != 200 {
				t.Fatalf("TargetQuarantine status subresource missing or rejected: code %d body %v", statusReply.Code, statusReply.Body)
			}
		})
	}
}

func TestRunRecoveryRecordAPIShape(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			_, call := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			collection := validationCollection("runrecoveryrecords")
			created := createObject(t, call, collection, validRecoveryRecord("rr-"+testUUID3))

			edited := mutateSpec(created, func(spec map[string]any) { spec["reason"] = "edited attestation" })
			expectRejected(t, replaceObject(t, call, collection, edited), "RunRecoveryRecord spec mutation")

			emptySteps := validRecoveryRecord("rr-empty-steps")
			spec := emptySteps["spec"].(map[string]any)
			spec["recoverySteps"] = []string{}
			expectRejected(t, call("POST", collection, jsonType, emptySteps), "RunRecoveryRecord empty recoverySteps")

			badUID := validRecoveryRecord("rr-bad-uid")
			spec = badUID["spec"].(map[string]any)
			runRef := spec["runRef"].(map[string]any)
			runRef["uid"] = "not-a-uuid"
			expectRejected(t, call("POST", collection, jsonType, badUID), "RunRecoveryRecord run uid shape")

			longActor := validRecoveryRecord("rr-long-actor")
			spec = longActor["spec"].(map[string]any)
			spec["actor"] = strings.Repeat("a", 257)
			expectRejected(t, call("POST", collection, jsonType, longActor), "RunRecoveryRecord actor bound")

			unknown := validRecoveryRecord("rr-unknown")
			spec = unknown["spec"].(map[string]any)
			spec["unexpected"] = "value"
			expectRejected(t, call("POST", collection+strictQuery, jsonType, unknown), "RunRecoveryRecord unknown field")

			statusObject := testenv.CloneObj(created)
			statusObject["status"] = obj{
				"state":       "Recorded",
				"persistedAt": "2027-01-15T00:00:00Z",
				"residuals": []obj{{
					"objectKey":  "batch/v1/Job/unguard/job-run",
					"apiVersion": "batch/v1",
					"kind":       "Job",
					"namespace":  "unguard",
					"name":       "job-run",
					"uid":        testUUID,
					"note":       "residual evidence copied from the run",
				}},
			}
			statusReply := call("PUT", collection+"/"+objectName(created)+"/status", jsonType, statusObject)
			if statusReply.Code != 200 {
				t.Fatalf("RunRecoveryRecord status subresource missing or rejected: code %d body %v", statusReply.Code, statusReply.Body)
			}

			omittedResiduals := testenv.CloneObj(statusReply.Body)
			omittedResiduals["status"] = obj{
				"state":       "Recorded",
				"persistedAt": "2027-01-15T00:00:00Z",
			}
			expectRejected(t, call("PUT", collection+"/"+objectName(created)+"/status", jsonType, omittedResiduals), "RunRecoveryRecord Recorded status without residuals")

			badStatus := testenv.CloneObj(statusReply.Body)
			status := badStatus["status"].(map[string]any)
			status["state"] = "Succeeded"
			expectRejected(t, call("PUT", collection+"/"+objectName(created)+"/status", jsonType, badStatus), "RunRecoveryRecord status state vocabulary")
		})
	}
}

func TestControlPlaneSamplesValidate(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			_, call := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			for _, sample := range []struct {
				path       string
				collection string
			}{
				{path: "../../../config/samples/emergencycontrol.yaml", collection: "emergencycontrols"},
				{path: "../../../config/samples/targetquarantine.yaml", collection: "targetquarantines"},
				{path: "../../../config/samples/runrecoveryrecord.yaml", collection: "runrecoveryrecords"},
			} {
				data, err := os.ReadFile(sample.path)
				if err != nil {
					t.Fatal(err)
				}
				object := obj{}
				if err := yaml.Unmarshal(data, &object); err != nil {
					t.Fatalf("parse %s: %v", sample.path, err)
				}
				createObject(t, call, validationCollection(sample.collection), object)
			}
		})
	}
}

func TestControlPlaneKindsAreClusterScoped(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			_, call := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			for _, resource := range []struct {
				plural string
				object obj
			}{
				{"emergencycontrols", validEmergencyControl("namespaced-control")},
				{"targetquarantines", validWorkloadQuarantine("tq-w-namespaced")},
				{"runrecoveryrecords", validRecoveryRecord("rr-namespaced")},
			} {
				collection := validationCollection(resource.plural)
				createObject(t, call, collection, resource.object)
				path := fmt.Sprintf("/apis/validation.kimera.dev/v1alpha1/namespaces/kimera-system/%s", resource.plural)
				reply := call("POST", path, jsonType, resource.object)
				if reply.Code != 404 && reply.Code != 405 {
					t.Fatalf("%s accepted a namespaced endpoint: code %d body %v", resource.plural, reply.Code, reply.Body)
				}
			}
		})
	}
}
