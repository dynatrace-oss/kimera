//go:build envtest

package apimatrix

// Fixture vocabulary for the lifecycle matrix: kind factories, valid-object shapes and the
// fieldValidation policy fixtures. Harness machinery aliases live in harness_test.go.

// kindUnderTest describes one of the seven kinds the matrix covers.
type kindUnderTest struct {
	Prefix  string
	Kind    string
	Group   string
	Plural  string
	Cluster bool
	Factory func(name string) obj
}

func collectionOf(k kindUnderTest) string {
	base := "/apis/" + k.Group + "/v1alpha1"
	if k.Cluster {
		return base + "/" + k.Plural
	}
	return base + "/namespaces/" + namespace + "/" + k.Plural
}

func validRecipeV1(name string) obj {
	return obj{
		"apiVersion": "validation.kimera.dev/v1alpha1", "kind": "ValidationRecipe",
		"metadata": obj{"name": name},
		"spec": obj{
			"version":              "validation-recipe/v1",
			"preconditions":        []string{"namespace_exists", "workload_present"},
			"targetSelector":       obj{"namespaces": []string{"unguard"}},
			"risk":                 "read_only",
			"trustedOperation":     "assess_namespace",
			"expectedSignals":      []string{"namespace_assessed", "workload_observed"},
			"evidenceRequirements": []string{"observation_reference"},
			"cleanup":              "none",
			"requiredCapabilities": []string{"entity_topology"},
		},
	}
}

func validRecipeV2(name string) obj {
	return obj{
		"apiVersion": "validation.kimera.dev/v1alpha1", "kind": "ValidationRecipe",
		"metadata": obj{"name": name},
		"spec": obj{
			"version":              "validation-recipe/v2",
			"preconditions":        []string{"namespace_exists", "workload_present"},
			"targetSelector":       obj{"namespaces": []string{"unguard"}},
			"risk":                 "mutating_bounded",
			"expectedSignals":      []string{"namespace_assessed", "workload_observed"},
			"evidenceRequirements": []string{"observation_reference", "bundle_reference"},
			"cleanup":              "rollback_full",
			"requiredCapabilities": []string{"entity_topology", "runtime_events"},
			"operations": []obj{{
				"type":       "mutate_deployment",
				"parameters": []obj{{"name": "container", "value": "adservice"}},
			}},
			"budgets": obj{"operations": 4, "mutations": 8, "wallClockSeconds": 600, "concurrency": 2},
		},
	}
}

func validRun(name string) obj {
	return obj{
		"apiVersion": "validation.kimera.dev/v1alpha1", "kind": "ValidationRun",
		"metadata": obj{"name": name, "namespace": namespace, "labels": obj{"kimera.dev/target-namespace": "unguard"}},
		"spec": obj{
			"recipeRef":    "mutate-deployment-baseline",
			"recipeDigest": hex64('a'),
			"planDigest":   hex64('b'),
			"target": obj{"namespaces": []obj{{
				"name": "unguard",
				"workloads": []obj{{
					"kind": "Deployment", "name": "adservice",
					"uid": "1b6c8d2e-4f5a-4b6c-9d7e-0f1a2b3c4d5e",
				}},
			}}},
			"deadline": "2027-01-15T00:00:00Z",
		},
	}
}

func validApproval(name string) obj {
	return obj{
		"apiVersion": "validation.kimera.dev/v1alpha1", "kind": "ValidationApproval",
		"metadata": obj{"name": name, "namespace": namespace},
		"spec": obj{
			"receipt": "eyJhbGciOiJFZERTQSJ9.eyJub25jZSI6IngifQ.zmFrZS1zaWduYXR1cmU",
		},
	}
}

func validNonceConsumed(name string) obj {
	return obj{
		"apiVersion": "validation.kimera.dev/v1alpha1", "kind": "ApprovalNonce",
		"metadata": obj{"name": name},
		"spec": obj{
			"state":         "Consumed",
			"receiptDigest": hex64('c'),
			"keyId":         hex64('d'),
			"issuer":        "kimera-trust-bundle",
			"expiresAt":     "2027-01-15T01:00:00Z",
			"consumedBy":    "1b6c8d2e-4f5a-4b6c-9d7e-0f1a2b3c4d5e",
			"consumedAt":    "2027-01-15T00:30:00Z",
		},
	}
}

func validNonceRevoked(name string) obj {
	return obj{
		"apiVersion": "validation.kimera.dev/v1alpha1", "kind": "ApprovalNonce",
		"metadata": obj{"name": name},
		"spec": obj{
			"state":            "Revoked",
			"receiptDigest":    hex64('c'),
			"keyId":            hex64('d'),
			"issuer":           "kimera-trust-bundle",
			"expiresAt":        "2027-01-15T01:00:00Z",
			"revokedAt":        "2027-01-14T12:00:00Z",
			"revocationReason": "operator key rotation",
		},
	}
}

func validPlan(name string) obj {
	return obj{
		"apiVersion": "remediation.kimera.dev/v1alpha1", "kind": "RemediationPlan",
		"metadata": obj{"name": name, "namespace": namespace},
		"spec": obj{
			"targetRef":      obj{"apiVersion": "apps/v1", "kind": "Deployment", "name": "adservice", "namespace": "unguard"},
			"proposalDigest": hex64('9'),
			"changeSet": []obj{{"kind": "PatchDeployment",
				"parameters": []obj{{"name": "field", "value": "spec.template.spec.containers"}}}},
			"ownershipAnalysis":    []obj{{"path": "spec.template.spec.containers", "manager": "kubectl", "resolution": "shared"}},
			"healthGuard":          obj{"requiredBaselines": []string{"service-health", "topology"}},
			"stabilizationSeconds": 300,
			"rollback":             obj{"changeSet": []obj{{"kind": "PatchDeployment", "parameters": []obj{{"name": "field", "value": "spec.template.spec.containers"}}}}},
			"verificationCriteria": obj{"findingRef": "kspm-finding-unguard-network", "window": obj{"notBefore": "2027-01-16T00:00:00Z", "expiresAt": "2027-01-17T00:00:00Z"}},
			"verificationWindow":   obj{"notBefore": "2027-01-15T00:00:00Z", "expiresAt": "2027-01-16T00:00:00Z"},
			"deadline":             "2027-01-17T00:00:00Z",
		},
	}
}

// validPlanGitops is the second change-material shape: gitopsRef instead of changeSet, for
// both the change material and the rollback material.
func validPlanGitops(name string) obj {
	object := validPlan(name)
	spec := specOf(object)
	delete(spec, "changeSet")
	spec["gitopsRef"] = obj{"ref": "git://github.com/dynatrace-oss/kimera-gitops/unguard/network-policy", "digest": hex64('8')}
	spec["rollback"] = obj{"gitopsRef": obj{"ref": "git://github.com/dynatrace-oss/kimera-gitops/unguard/network-policy-revert", "digest": hex64('7')}}
	return object
}

func validProviderBinding(name string) obj {
	return obj{
		"apiVersion": "evidence.kimera.dev/v1alpha1", "kind": "ProviderBinding",
		"metadata": obj{"name": name, "namespace": namespace},
		"spec": obj{
			"owner":    "security-validation-team",
			"provider": "dynatrace",
			"source":   "https://dynatrace.example.com/api/v2/settings/objects",
			"manifest": obj{"ref": "signed-manifest://dynatrace/production-binding", "digest": hex64('e')},
		},
	}
}

func validEvidenceBundle(name string) obj {
	return obj{
		"apiVersion": "evidence.kimera.dev/v1alpha1", "kind": "EvidenceBundle",
		"metadata": obj{"name": name, "namespace": namespace},
		"spec": obj{
			"owner":      "security-validation-team",
			"bindingRef": "dynatrace-production",
			"source":     "https://dynatrace.example.com/api/v2/evidence/unguard",
			"manifest":   obj{"ref": "signed-manifest://dynatrace/unguard-assessment", "digest": hex64('f')},
			"hashes": []obj{
				{"ref": "observation-unguard-2027-01-15", "sha256": hex64('7')},
			},
			"schemaVersions": []obj{{"document": "evidence-bundle", "version": "evidence-bundle/v1"}},
			"providerRefs": []obj{
				{"source": "dynatrace", "environment": "production", "kind": "observation", "nativeId": "obs-unguard-2027-01-15"},
			},
			"retention":    obj{"days": 90, "expiresAt": "2027-04-15T00:00:00Z"},
			"redaction":    obj{"state": "unredacted"},
			"evidenceRefs": []string{"observation-unguard-2027-01-15"},
		},
	}
}

func kindsUnderTest() []kindUnderTest {
	return []kindUnderTest{
		{Prefix: "rc1", Kind: "ValidationRecipe", Group: "validation.kimera.dev", Plural: "validationrecipes", Cluster: true, Factory: validRecipeV1},
		{Prefix: "run", Kind: "ValidationRun", Group: "validation.kimera.dev", Plural: "validationruns", Factory: validRun},
		{Prefix: "appr", Kind: "ValidationApproval", Group: "validation.kimera.dev", Plural: "validationapprovals", Factory: validApproval},
		{Prefix: "apnc", Kind: "ApprovalNonce", Group: "validation.kimera.dev", Plural: "approvalnonces", Cluster: true, Factory: validNonceConsumed},
		{Prefix: "rplan", Kind: "RemediationPlan", Group: "remediation.kimera.dev", Plural: "remediationplans", Factory: validPlan},
		{Prefix: "pb", Kind: "ProviderBinding", Group: "evidence.kimera.dev", Plural: "providerbindings", Factory: validProviderBinding},
		{Prefix: "eb", Kind: "EvidenceBundle", Group: "evidence.kimera.dev", Plural: "evidencebundles", Factory: validEvidenceBundle},
	}
}

func policyObject() obj {
	resources := []string{}
	for _, k := range kindsUnderTest() {
		resources = append(resources, k.Plural, k.Plural+"/status")
	}
	return obj{
		"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy",
		"metadata": obj{"name": policyName},
		"spec": obj{
			"failurePolicy": "Fail",
			"matchConstraints": obj{"resourceRules": []obj{{
				"operations":  []string{"CREATE", "UPDATE"},
				"apiGroups":   []string{"validation.kimera.dev", "remediation.kimera.dev", "evidence.kimera.dev"},
				"apiVersions": []string{"*"},
				"resources":   resources,
			}}},
			"validations": []obj{{
				"expression": "has(request.options) && has(request.options.fieldValidation) && request.options.fieldValidation == 'Strict'",
				"message":    policyMessage,
				"reason":     "Forbidden",
			}},
		},
	}
}

func bindingObject() obj {
	return obj{
		"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding",
		"metadata": obj{"name": policyName},
		"spec":     obj{"policyName": policyName, "validationActions": []string{"Deny"}},
	}
}
