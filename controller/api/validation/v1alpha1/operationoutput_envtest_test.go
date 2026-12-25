//go:build envtest

package v1alpha1_test

import (
	"strings"
	"testing"

	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
)

const (
	outputRunUID       = "aaaaaaaa-1111-4111-8111-111111111111"
	outputOperationID  = "bbbbbbbb-2222-4222-8222-222222222222"
	outputDigestSHA256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func outputCollection(namespace string) string {
	return "/apis/validation.kimera.dev/v1alpha1/namespaces/" + namespace + "/operationoutputs"
}

func validOperationOutput(name string) obj {
	return obj{
		"apiVersion": "validation.kimera.dev/v1alpha1",
		"kind":       "OperationOutput",
		"metadata":   obj{"name": name, "namespace": "default"},
		"spec": obj{
			"runUid":       outputRunUID,
			"operationId":  outputOperationID,
			"outputDigest": outputDigestSHA256,
			"output":       `{"version":"operation-output/v1"}`,
		},
	}
}

func TestOperationOutputAPIShape(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			_, call := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			collection := outputCollection("default")
			created := createObject(t, call, collection, validOperationOutput("opout-"+outputOperationID))
			if created["spec"].(map[string]any)["runUid"] != outputRunUID {
				t.Fatalf("round-trip lost runUid: %v", created)
			}

			for _, field := range []string{"runUid", "operationId", "outputDigest", "output"} {
				missing := validOperationOutput("opout-missing-" + field)
				delete(missing["spec"].(map[string]any), field)
				expectRejected(t, call("POST", collection, jsonType, missing), "OperationOutput missing "+field)
			}

			upperUID := validOperationOutput("opout-upper-uid")
			upperUID["spec"].(map[string]any)["runUid"] = strings.ToUpper(outputRunUID)
			expectRejected(t, call("POST", collection, jsonType, upperUID), "OperationOutput uppercase runUid")

			for dimension, digest := range map[string]string{
				"short":       "abc123",
				"nonhex":      strings.Repeat("g", 64),
				"uppercase":   strings.ToUpper(outputDigestSHA256),
				"over-length": outputDigestSHA256 + "00",
			} {
				bad := validOperationOutput("opout-digest-" + dimension)
				bad["spec"].(map[string]any)["outputDigest"] = digest
				expectRejected(t, call("POST", collection, jsonType, bad), "OperationOutput outputDigest "+dimension)
			}

			empty := validOperationOutput("opout-empty-output")
			empty["spec"].(map[string]any)["output"] = ""
			expectRejected(t, call("POST", collection, jsonType, empty), "OperationOutput empty output")

			oversize := validOperationOutput("opout-oversize-output")
			oversize["spec"].(map[string]any)["output"] = strings.Repeat("x", 16385)
			expectRejected(t, call("POST", collection, jsonType, oversize), "OperationOutput output over 16384 characters")

			boundary := validOperationOutput("opout-boundary-output")
			boundary["spec"].(map[string]any)["output"] = strings.Repeat("x", 16384)
			createObject(t, call, collection, boundary)

			unknown := validOperationOutput("opout-unknown-field")
			unknown["spec"].(map[string]any)["unexpected"] = "value"
			expectRejected(t, call("POST", collection+strictQuery, jsonType, unknown), "OperationOutput unknown field")

			edited := mutateSpec(created, func(spec map[string]any) { spec["output"] = `{"version":"operation-output/v2"}` })
			expectRejected(t, replaceObject(t, call, collection, edited), "OperationOutput spec mutation")

			statusObject := testenv.CloneObj(created)
			statusObject["status"] = obj{"observedGeneration": 1}
			statusReply := call("PUT", collection+"/"+objectName(created)+"/status", jsonType, statusObject)
			if statusReply.Code != 404 && statusReply.Code != 405 {
				t.Fatalf("OperationOutput unexpectedly exposes a status subresource: code %d body %v", statusReply.Code, statusReply.Body)
			}

			clusterReply := call("POST", validationCollection("operationoutputs"), jsonType, validOperationOutput("opout-cluster-endpoint"))
			if clusterReply.Code != 404 && clusterReply.Code != 405 {
				t.Fatalf("OperationOutput accepted a cluster-scoped endpoint: code %d body %v", clusterReply.Code, clusterReply.Body)
			}
		})
	}
}
