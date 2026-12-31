package main

import (
	"context"
	"fmt"
	"testing"

	authenticationv1 "k8s.io/api/authentication/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	clienttesting "k8s.io/client-go/testing"

	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

// tokenFloorAdmin mimics the apiserver rule that rejects a TokenRequest shorter than 600 seconds.
func tokenFloorAdmin(t *testing.T) *harnesskit.Clients {
	t.Helper()
	kube := fake.NewClientset()
	kube.PrependReactor("create", "serviceaccounts/token", func(action clienttesting.Action) (bool, runtime.Object, error) {
		request := action.(clienttesting.CreateAction).GetObject().(*authenticationv1.TokenRequest)
		if seconds := *request.Spec.ExpirationSeconds; seconds < 600 {
			return true, nil, apierrors.NewInvalid(authenticationv1.SchemeGroupVersion.WithKind("TokenRequest").GroupKind(), "",
				nil)
		}
		request.Status.Token = "token"
		return true, request, nil
	})
	return &harnesskit.Clients{Config: &rest.Config{Host: "https://127.0.0.1:1"}, Kube: kube}
}

func TestActivationCredentialMeetsTokenFloor(t *testing.T) {
	credential, err := newActivationCredential(context.Background(), tokenFloorAdmin(t), "agent")
	if err != nil {
		t.Fatal(fmt.Errorf("activation credential: %w", err))
	}
	if credential.tokenSHA256 == "" {
		t.Fatal("activation credential carries no token digest")
	}
}

func TestRunDeletionClientImpersonatesControllerThroughMasters(t *testing.T) {
	admin := &rest.Config{Host: "https://127.0.0.1:1", BearerToken: "admin"}
	config := runDeletionConfig(admin, "agent")
	if config.Impersonate.UserName != controllerUser || len(config.Impersonate.Groups) != 1 || config.Impersonate.Groups[0] != "system:masters" {
		t.Fatalf("impersonation = %+v", config.Impersonate)
	}
	if config.BearerToken != "admin" || config.UserAgent != "agent" || admin.Impersonate.UserName != "" {
		t.Fatalf("config = %+v, admin mutated = %+v", config, admin.Impersonate)
	}
}
