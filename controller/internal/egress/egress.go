package egress

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

const (
	managedByLabel = "app.kubernetes.io/managed-by"
	managedByValue = "kimera"
)

// Protocol is a transport allowed for an egress destination.
type Protocol string

const (
	ProtocolTCP  Protocol = "TCP"
	ProtocolUDP  Protocol = "UDP"
	ProtocolSCTP Protocol = "SCTP"
)

// DeclaredDestination is the typed declaration a trusted source supplies for one egress destination.
type DeclaredDestination struct {
	CIDR     string
	Except   []string
	Ports    []int32
	Protocol Protocol
}

// Destination is a validated egress allow entry. Only ParseDestination produces one.
type Destination struct {
	cidr     string
	except   []string
	ports    []int32
	protocol Protocol
}

// ParseDestination validates a declaration as a literal, non-default network with explicit ports.
func ParseDestination(decl DeclaredDestination) (Destination, error) {
	parsed, err := netip.ParsePrefix(decl.CIDR)
	if err != nil {
		return Destination{}, errors.New("egress destination: cidr is not a literal network")
	}
	block := parsed.Masked()
	blockOnes := block.Bits()
	if blockOnes == 0 {
		return Destination{}, errors.New("egress destination: default route is not allowed")
	}
	except := make([]string, 0, len(decl.Except))
	for _, raw := range decl.Except {
		parsedSub, err := netip.ParsePrefix(raw)
		if err != nil {
			return Destination{}, errors.New("egress destination: except entry is not a literal network")
		}
		sub := parsedSub.Masked()
		subOnes := sub.Bits()
		if !block.Contains(sub.Addr()) || subOnes < blockOnes {
			return Destination{}, errors.New("egress destination: except entry lies outside the destination")
		}
		except = append(except, sub.String())
	}
	if len(decl.Ports) == 0 {
		return Destination{}, errors.New("egress destination: at least one port is required")
	}
	for _, port := range decl.Ports {
		if port < 1 || port > 65535 {
			return Destination{}, errors.New("egress destination: port is outside 1-65535")
		}
	}
	switch decl.Protocol {
	case ProtocolTCP, ProtocolUDP, ProtocolSCTP:
	default:
		return Destination{}, errors.New("egress destination: protocol is not allowed")
	}
	return Destination{
		cidr:     block.String(),
		except:   except,
		ports:    slices.Clone(decl.Ports),
		protocol: decl.Protocol,
	}, nil
}

// BuildAllowPolicy returns an egress allow policy scoped to pods matching runLabels.
func BuildAllowPolicy(namespace string, runLabels map[string]string, dests []Destination) (*networkingv1.NetworkPolicy, error) {
	if namespace == "" {
		return nil, errors.New("egress allow policy: namespace is required")
	}
	if len(runLabels) == 0 {
		return nil, errors.New("egress allow policy: run label selector is required")
	}
	if len(dests) == 0 {
		return nil, errors.New("egress allow policy: at least one destination is required")
	}
	rules := make([]networkingv1.NetworkPolicyEgressRule, 0, len(dests))
	for _, dest := range dests {
		if dest.cidr == "" || len(dest.ports) == 0 {
			return nil, errors.New("egress allow policy: destination was not produced by ParseDestination")
		}
		protocol := corev1.Protocol(dest.protocol)
		ports := make([]networkingv1.NetworkPolicyPort, 0, len(dest.ports))
		for _, port := range dest.ports {
			ports = append(ports, networkingv1.NetworkPolicyPort{
				Protocol: &protocol,
				Port:     &intstr.IntOrString{Type: intstr.Int, IntVal: port},
			})
		}
		rules = append(rules, networkingv1.NetworkPolicyEgressRule{
			To: []networkingv1.NetworkPolicyPeer{{
				IPBlock: &networkingv1.IPBlock{CIDR: dest.cidr, Except: slices.Clone(dest.except)},
			}},
			Ports: ports,
		})
	}
	return &networkingv1.NetworkPolicy{
		TypeMeta: metav1.TypeMeta{APIVersion: networkingv1.SchemeGroupVersion.String(), Kind: "NetworkPolicy"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "kimera-egress-" + selectorDigest(runLabels),
			Namespace: namespace,
			Labels:    map[string]string{managedByLabel: managedByValue},
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: maps.Clone(runLabels)},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress:      rules,
		},
	}, nil
}

// selectorDigest derives a stable policy name suffix from the run label selector.
func selectorDigest(labels map[string]string) string {
	parts := make([]string, 0, len(labels))
	for _, key := range slices.Sorted(maps.Keys(labels)) {
		parts = append(parts, key+"="+labels[key])
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, ",")))
	return hex.EncodeToString(sum[:])[:12]
}
