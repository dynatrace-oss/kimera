//go:build envtest

package rbacmatrix

import (
	"strings"
)

// Shared object shapes for the enforcement and admission suites. The compliant probe
// workload shapes implement every probe security default of task list line 321 so the
// positive admission cases exercise the whole contract.

const (
	operatorNamespace = "kimera-system"
	managedNamespace  = "unguard"
	otherNamespace    = "otherns"

	controllerSA  = "kimera-controller"
	revokerSA     = "kimera-revoker"
	runnerAPI     = "kimera-runner-api-observer"
	runnerConn    = "kimera-runner-connectivity-probe"
	runnerBound   = "kimera-runner-boundary-probe"
	runnerMeasure = "kimera-runner-measurement"

	runLabel        = "kimera.dev/run-id"
	opLabel         = "kimera.dev/operation-id"
	runLabelV       = "run-fixture-1"
	opLabelV        = "op-fixture-1"
	policyVAP       = "kimera-runner-admission.validation.kimera.dev"
	deletePolicyVAP = "kimera-run-deletion.validation.kimera.dev"
	digestA         = "sha256:" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	imageGood       = "registry.example.com/kimera/probe@" + digestA
	jsonStrict      = "application/json"
	controllerUser  = "system:serviceaccount:" + operatorNamespace + ":" + controllerSA
	// tenantWriterUser is the non-controller oracle of the B12 authorship evidence: an
	// identity holding Pod/Job write permission in the managed namespace, exactly the
	// adoption-forgery actor of review finding F-B. The cert user needs no ServiceAccount
	// object; authorization matches the exact username against the test-only binding.
	tenantWriterUser = "system:serviceaccount:" + managedNamespace + ":tenant-writer"

	jobControllerSAUser       = "system:serviceaccount:kube-system:job-controller"
	kubeControllerManagerUser = "system:kube-controller-manager"
)

func runLabels() obj {
	return obj{runLabel: runLabelV, opLabel: opLabelV}
}

// compliantContainerSecurity carries every container-level probe default.
func compliantContainerSecurity() obj {
	return obj{
		"readOnlyRootFilesystem":   true,
		"allowPrivilegeEscalation": false,
		"capabilities":             obj{"drop": []string{"ALL"}},
	}
}

func compliantResources() obj {
	return obj{
		"requests": obj{"cpu": "10m", "memory": "16Mi"},
		"limits":   obj{"cpu": "100m", "memory": "64Mi"},
	}
}

// compliantPodSpec is the podspec half of the probe contract: approved runner SA,
// digest-pinned image, security defaults, deadline, bounded resources.
func compliantPodSpec(sa string, automount any) obj {
	spec := obj{
		"serviceAccountName":            sa,
		"activeDeadlineSeconds":         300,
		"restartPolicy":                 "Never",
		"terminationGracePeriodSeconds": 5,
		"securityContext": obj{
			"runAsNonRoot":   true,
			"seccompProfile": obj{"type": "RuntimeDefault"},
		},
		"containers": []obj{{
			"name":            "probe",
			"image":           imageGood,
			"securityContext": compliantContainerSecurity(),
			"resources":       compliantResources(),
		}},
	}
	if automount != nil {
		spec["automountServiceAccountToken"] = automount
	}
	return spec
}

// compliantPod is a run-labeled bare probe pod passing every admission invariant.
func compliantPod(name, sa string, automount any) obj {
	return obj{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": obj{"name": name, "namespace": managedNamespace, "labels": runLabels()},
		"spec":     compliantPodSpec(sa, automount),
	}
}

// compliantJob is a run-labeled probe job passing every admission invariant, including
// job-level deadline, TTL and template labels.
func compliantJob(name, sa string, automount any) obj {
	return obj{
		"apiVersion": "batch/v1", "kind": "Job",
		"metadata": obj{"name": name, "namespace": managedNamespace, "labels": runLabels()},
		"spec": obj{
			"activeDeadlineSeconds":   300,
			"ttlSecondsAfterFinished": 600,
			"backoffLimit":            0,
			"template": obj{
				"metadata": obj{"labels": runLabels()},
				"spec":     compliantPodSpec(sa, automount),
			},
		},
	}
}

func validNonceBody(name string) obj {
	return obj{
		"apiVersion": "validation.kimera.dev/v1alpha1", "kind": "ApprovalNonce",
		"metadata": obj{"name": name},
		"spec": obj{
			"state":         "Consumed",
			"receiptDigest": strings.Repeat("c", 64),
			"keyId":         strings.Repeat("d", 64),
			"issuer":        "kimera-trust-bundle",
			"expiresAt":     "2027-01-15T01:00:00Z",
		},
	}
}

func validSSARBody() obj {
	// The granted operation under the reduced matrix: pods create in the managed
	// namespace is the single workload write the controller retains for dry-run
	// admission measurement.
	return obj{
		"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
		"metadata": obj{"name": ""},
		"spec":     obj{"resourceAttributes": obj{"verb": "create", "group": "", "resource": "pods", "namespace": managedNamespace}},
	}
}

func validSSRRBody() obj {
	return obj{
		"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectRulesReview",
		"spec": obj{"namespace": managedNamespace},
	}
}

func validEventBody(name, ns string) obj {
	return obj{
		"apiVersion": "v1", "kind": "Event",
		"metadata":       obj{"name": name, "namespace": ns},
		"involvedObject": obj{"apiVersion": "v1", "kind": "Pod", "name": "probe", "namespace": ns},
		"reason":         "ProbeFixture",
		"message":        "fixture event",
		"type":           "Normal",
		"firstTimestamp": "2027-01-15T00:00:00Z",
		"lastTimestamp":  "2027-01-15T00:00:00Z",
		"source":         obj{"component": "kimera-fixture"},
	}
}

func validLeaseBody(name, ns string) obj {
	return obj{
		"apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
		"metadata": obj{"name": name, "namespace": ns},
		"spec":     obj{"leaseDurationSeconds": 30},
	}
}

// createBodies maps a group/resource pair to the body factory for create-positive probes.
// Every other probe operates on missing objects: authorization precedes existence
// resolution, so a permitted write to a missing object is observable as not-403.
func createBodyFor(group, resource, ns string) obj {
	base := strings.Split(resource, "/")[0]
	switch group + "/" + base {
	case "batch/jobs":
		return compliantJob("probe-job-create", runnerConn, false)
	case "/pods":
		return compliantPod("probe-pod-create", runnerConn, false)
	case "validation.kimera.dev/approvalnonces":
		return validNonceBody("nonce-" + strings.Repeat("e", 64))
	case "/events":
		return validEventBody("probe-event", ns)
	case "coordination.k8s.io/leases":
		return validLeaseBody("probe-lease", ns)
	case "authorization.k8s.io/selfsubjectaccessreviews":
		return validSSARBody()
	case "authorization.k8s.io/selfsubjectrulesreviews":
		return validSSRRBody()
	}
	return obj{
		"apiVersion": "v1", "kind": "Unknown",
		"metadata": obj{"name": "probe-generic", "namespace": ns},
	}
}
