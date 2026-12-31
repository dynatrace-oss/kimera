package egress

import (
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
)

func validDecl() DeclaredDestination {
	return DeclaredDestination{
		CIDR:     "10.20.0.0/16",
		Except:   []string{"10.20.5.0/24"},
		Ports:    []int32{443},
		Protocol: ProtocolTCP,
	}
}

func mustParse(t *testing.T) Destination {
	t.Helper()
	dest, err := ParseDestination(validDecl())
	if err != nil {
		t.Fatalf("parse valid destination: %v", err)
	}
	return dest
}

func TestEgressDestinationRejectsHostnameAndWildcard(t *testing.T) {
	cases := []string{
		"example.com/24",
		"0.0.0.0/0",
		"::/0",
		"*",
		"10.0.0.0/33",
		"10.0.0.0 /8",
	}
	for _, cidr := range cases {
		decl := validDecl()
		decl.CIDR = cidr
		if _, err := ParseDestination(decl); err == nil {
			t.Fatalf("cidr %q: want error, got nil", cidr)
		}
	}
}

func TestEgressDestinationRejectsUntrustedString(t *testing.T) {
	hostile := []string{
		"10.0.0.0/8; rm -rf /",
		"$(id)/8",
		"--privileged/8",
		"10.0.0.0/8\n0.0.0.0/0",
		"10.0.0.0/8,0.0.0.0/0",
		"\u0031\u0030.0.0.0/8\u200b",
	}
	for _, value := range hostile {
		decl := validDecl()
		decl.CIDR = value
		if _, err := ParseDestination(decl); err == nil {
			t.Fatalf("cidr %q: want error, got nil", value)
		}
		decl = validDecl()
		decl.Except = []string{value}
		if _, err := ParseDestination(decl); err == nil {
			t.Fatalf("except %q: want error, got nil", value)
		}
	}
	outside := validDecl()
	outside.Except = []string{"192.168.0.0/16"}
	if _, err := ParseDestination(outside); err == nil {
		t.Fatal("except outside destination: want error, got nil")
	}
	noPorts := validDecl()
	noPorts.Ports = nil
	if _, err := ParseDestination(noPorts); err == nil {
		t.Fatal("empty ports: want error, got nil")
	}
	badPort := validDecl()
	badPort.Ports = []int32{0}
	if _, err := ParseDestination(badPort); err == nil {
		t.Fatal("port 0: want error, got nil")
	}
	badProtocol := validDecl()
	badProtocol.Protocol = "ICMP"
	if _, err := ParseDestination(badProtocol); err == nil {
		t.Fatal("protocol ICMP: want error, got nil")
	}
}

func TestBuildAllowPolicyScopedToRunLabels(t *testing.T) {
	labels := map[string]string{"kimera.example/run-id": "run-1"}
	policy, err := BuildAllowPolicy("unguard", labels, []Destination{mustParse(t)})
	if err != nil {
		t.Fatalf("build policy: %v", err)
	}
	if policy.Labels["app.kubernetes.io/managed-by"] != "kimera" {
		t.Fatalf("managed-by label = %q, want kimera", policy.Labels["app.kubernetes.io/managed-by"])
	}
	if policy.Spec.PodSelector.MatchLabels["kimera.example/run-id"] != "run-1" {
		t.Fatalf("pod selector = %v, want run label", policy.Spec.PodSelector.MatchLabels)
	}
	if len(policy.Spec.PolicyTypes) != 1 || policy.Spec.PolicyTypes[0] != networkingv1.PolicyTypeEgress {
		t.Fatalf("policy types = %v, want [Egress]", policy.Spec.PolicyTypes)
	}
	rule := policy.Spec.Egress[0]
	if rule.To[0].IPBlock.CIDR != "10.20.0.0/16" || len(rule.To[0].IPBlock.Except) != 1 || rule.To[0].IPBlock.Except[0] != "10.20.5.0/24" {
		t.Fatalf("ip block = %+v, want 10.20.0.0/16 except 10.20.5.0/24", rule.To[0].IPBlock)
	}
	if rule.Ports[0].Port.IntVal != 443 || *rule.Ports[0].Protocol != "TCP" {
		t.Fatalf("port rule = %+v, want TCP 443", rule.Ports[0])
	}
}

func TestBuildAllowPolicyNeverNamespaceWide(t *testing.T) {
	dest := mustParse(t)
	if _, err := BuildAllowPolicy("unguard", nil, []Destination{dest}); err == nil {
		t.Fatal("nil labels: want error, got nil")
	}
	if _, err := BuildAllowPolicy("unguard", map[string]string{}, []Destination{dest}); err == nil {
		t.Fatal("empty labels: want error, got nil")
	}
	if _, err := BuildAllowPolicy("", map[string]string{"a": "b"}, []Destination{dest}); err == nil {
		t.Fatal("empty namespace: want error, got nil")
	}
	if _, err := BuildAllowPolicy("unguard", map[string]string{"a": "b"}, nil); err == nil {
		t.Fatal("no destinations: want error, got nil")
	}
	if _, err := BuildAllowPolicy("unguard", map[string]string{"a": "b"}, []Destination{{}}); err == nil {
		t.Fatal("zero destination: want error, got nil")
	}
}
