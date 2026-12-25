//go:build envtest

package rbacmatrix

import (
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
)

// testImpersonation proves the controller identity cannot impersonate anyone: the
// apiserver rejects the impersonation itself, before any authorization of the target
// call. Uses a typed client because impersonation is a client-level transport concern.
func testImpersonation(t *testing.T, controllerCfg *rest.Config, write func(obj)) {
	t.Helper()
	cfg := rest.CopyConfig(controllerCfg)
	cfg.Impersonate = rest.ImpersonationConfig{UserName: "system:admin"}
	clientset, err := kubernetes.NewForConfig(cfg)
	testenv.Check(t, err)
	_, err = clientset.CoreV1().Namespaces().List(t.Context(), metav1.ListOptions{Limit: 1})
	errText := ""
	if err != nil {
		errText = err.Error()
	}
	write(obj{"control": "impersonate", "error": errText})
	if err == nil || !strings.Contains(errText, "forbidden") {
		t.Errorf("impersonation not denied: %v", err)
	}
}

// testSSARPreflight proves the controller can create SelfSubjectAccessReviews and
// SelfSubjectRulesReviews for preflight reporting, that the content is informational
// (a denied permission reports allowed=false), and that TokenRequest creation against a
// runner ServiceAccount is denied: the bound projected token inside the Pod is the only
// sanctioned credential path.
func testSSARPreflight(t *testing.T, clients map[string]testenv.Caller, write func(obj)) {
	t.Helper()
	controller := clients["controller"]
	r := controller("POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", jsonStrict, validSSARBody())
	write(obj{"control": "ssar-create", "code": r.Code, "body": r.Body})
	if r.Code != 201 {
		t.Errorf("SSAR create: HTTP %d message %v", r.Code, r.Body["message"])
	}
	status, _ := r.Body["status"].(obj)
	if allowed, _ := status["allowed"].(bool); !allowed {
		t.Errorf("SSAR for granted pods create reports allowed=%v", status["allowed"])
	}

	denied := validSSARBody()
	denied["spec"].(obj)["resourceAttributes"].(obj)["resource"] = "secrets"
	rd := controller("POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", jsonStrict, denied)
	write(obj{"control": "ssar-denied-content", "code": rd.Code, "body": rd.Body})
	if rd.Code != 201 {
		t.Errorf("SSAR create for denied resource: HTTP %d message %v", rd.Code, rd.Body["message"])
	}
	dstatus, _ := rd.Body["status"].(obj)
	if allowed, _ := dstatus["allowed"].(bool); allowed {
		t.Error("SSAR for secrets get reports allowed=true; preflight content must report the truth")
	}

	rr := controller("POST", "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews", jsonStrict, validSSRRBody())
	write(obj{"control": "ssrr-create", "code": rr.Code})
	if rr.Code != 201 {
		t.Errorf("SSRR create: HTTP %d message %v", rr.Code, rr.Body["message"])
	}

	tok := controller("POST", "/api/v1/namespaces/"+managedNamespace+"/serviceaccounts/"+runnerAPI+"/token", jsonStrict,
		obj{"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": obj{"audiences": []string{"https://kubernetes.default.svc"}}})
	write(obj{"control": "tokenrequest", "code": tok.Code, "message": tok.Body["message"]})
	if tok.Code != 403 {
		t.Errorf("TokenRequest by controller: HTTP %d, want 403", tok.Code)
	}
}
