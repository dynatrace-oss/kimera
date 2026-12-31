//go:build envtest

package v1alpha1_test

import (
	"testing"

	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
)

func validRecipeV1(name string) obj {
	return obj{
		"apiVersion": "validation.kimera.dev/v1alpha1",
		"kind":       "ValidationRecipe",
		"metadata":   obj{"name": name},
		"spec": obj{
			"version":              "validation-recipe/v1",
			"preconditions":        []string{"namespace_exists"},
			"targetSelector":       obj{"namespaces": []string{"unguard"}},
			"risk":                 "read_only",
			"trustedOperation":     "assess_namespace",
			"expectedSignals":      []string{"namespace_assessed"},
			"evidenceRequirements": []string{"observation_reference"},
			"cleanup":              "none",
			"requiredCapabilities": []string{},
		},
	}
}

func recipeWithWindow(name, window string) obj {
	object := validRecipeV1(name)
	object["spec"].(map[string]any)["observationWindow"] = window
	return object
}

func TestValidationRecipeObservationWindow(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			_, call := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			collection := validationCollection("validationrecipes")

			createObject(t, call, collection, validRecipeV1("recipe-window-absent"))
			for _, accepted := range []string{"30m", "24h", "1h30m", "1s"} {
				createObject(t, call, collection, recipeWithWindow("recipe-window-ok-"+accepted, accepted))
			}
			for dimension, window := range map[string]string{
				"zero":        "0s",
				"negative":    "-5m",
				"malformed":   "not-a-duration",
				"over-24h":    "24h1s",
				"day-spelled": "25h",
			} {
				expectRejected(t, call("POST", collection, jsonType, recipeWithWindow("recipe-window-bad-"+dimension, window)), "observationWindow "+dimension)
			}

			created := createObject(t, call, collection, recipeWithWindow("recipe-window-immutable", "30m"))
			edited := mutateSpec(created, func(spec map[string]any) { spec["observationWindow"] = "45m" })
			expectRejected(t, replaceObject(t, call, collection, edited), "observationWindow mutation under spec immutability")
			createdBare := createObject(t, call, collection, validRecipeV1("recipe-window-added-later"))
			withWindow := mutateSpec(createdBare, func(spec map[string]any) { spec["observationWindow"] = "30m" })
			expectRejected(t, replaceObject(t, call, collection, withWindow), "observationWindow addition after creation")

			v2 := obj{
				"apiVersion": "validation.kimera.dev/v1alpha1",
				"kind":       "ValidationRecipe",
				"metadata":   obj{"name": "recipe-window-v2"},
				"spec": obj{
					"version":              "validation-recipe/v2",
					"preconditions":        []string{"namespace_exists"},
					"targetSelector":       obj{"namespaces": []string{"unguard"}},
					"risk":                 "read_only",
					"expectedSignals":      []string{"namespace_assessed"},
					"evidenceRequirements": []string{"observation_reference"},
					"cleanup":              "none",
					"requiredCapabilities": []string{},
					"observationWindow":    "10m",
					"operations":           []obj{{"type": "assess_namespace", "parameters": []obj{}}},
					"budgets":              obj{"operations": 1, "mutations": 1, "wallClockSeconds": 600, "concurrency": 1},
				},
			}
			createObject(t, call, collection, v2)
		})
	}
}
