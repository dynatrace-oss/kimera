package credclosure

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/util/cert"
)

const (
	apiPort        = "443"
	hostKey        = "KUBERNETES_SERVICE_HOST"
	portKey        = "KUBERNETES_SERVICE_PORT"
	verdictPass    = "pass"
	verdictFail    = "fail"
	runtimeHome    = "/"
	servicePortTag = "KUBERNETES_PORT_443_TCP"
)

// systemEnvironment is the kubelet's master-service link set for one ClusterIP.
func systemEnvironment(host string) map[string]string {
	url := "tcp://" + net.JoinHostPort(host, apiPort)
	return map[string]string{
		hostKey:                         host,
		portKey:                         apiPort,
		"KUBERNETES_SERVICE_PORT_HTTPS": apiPort,
		"KUBERNETES_PORT":               url,
		servicePortTag:                  url,
		servicePortTag + "_PROTO":       "tcp",
		servicePortTag + "_PORT":        apiPort,
		servicePortTag + "_ADDR":        host,
	}
}

func systemKeys() []string { return sortedKeys(systemEnvironment("")) }

// SystemEnvironment derives the eight system keys from the live default/kubernetes Service.
func SystemEnvironment(service *corev1.Service) (map[string]string, error) {
	if service == nil || service.Namespace != "default" || service.Name != "kubernetes" {
		return nil, errors.New("derive system environment: want Service default/kubernetes")
	}
	ports := service.Spec.Ports
	if len(ports) != 1 || ports[0].Name != "https" || ports[0].Port != 443 || ports[0].Protocol != corev1.ProtocolTCP {
		return nil, fmt.Errorf("derive system environment: want one TCP port https/443, got %v", ports)
	}
	if _, err := netip.ParseAddr(service.Spec.ClusterIP); err != nil {
		return nil, fmt.Errorf("derive system environment: ClusterIP: %w", err)
	}
	return systemEnvironment(service.Spec.ClusterIP), nil
}

// EnvVerdict is the value-free record of a process environment check.
type EnvVerdict struct {
	Keys    []string `json:"keys"`
	Verdict string   `json:"verdict"`
}

// VerifyProcessEnv checks a NUL-delimited /proc environ capture; it reports keys, never values.
func VerifyProcessEnv(environ []byte, rendered []corev1.EnvVar, serviceHost, servicePort string) (EnvVerdict, error) {
	values, err := parseEnviron(environ)
	verdict := EnvVerdict{Keys: sortedKeys(values), Verdict: verdictFail}
	if err != nil {
		return verdict, err
	}
	want := []string{"HOME", "HOSTNAME", "PATH"}
	want = append(want, systemKeys()...)
	expected := map[string]string{hostKey: serviceHost, portKey: servicePort, "HOME": runtimeHome}
	for _, e := range environment("", "") {
		want = append(want, e.Name)
		i := slices.IndexFunc(rendered, func(r corev1.EnvVar) bool { return r.Name == e.Name })
		if i < 0 {
			return verdict, fmt.Errorf("verify process environment: manifest lacks %s", e.Name)
		}
		expected[e.Name] = rendered[i].Value
	}
	slices.Sort(want)
	if !slices.Equal(verdict.Keys, want) {
		return verdict, fmt.Errorf("verify process environment: key set differs: got %d keys, want %d", len(verdict.Keys), len(want))
	}
	for _, key := range sortedKeys(expected) {
		if values[key] != expected[key] {
			return verdict, fmt.Errorf("verify process environment: %s has an unexpected value", key)
		}
	}
	verdict.Verdict = verdictPass
	return verdict, nil
}

// parseEnviron returns the well-formed keys even on error; errors never quote an entry.
func parseEnviron(environ []byte) (map[string]string, error) {
	values := map[string]string{}
	body, terminated := strings.CutSuffix(string(environ), "\x00")
	if !terminated {
		return values, errors.New("parse environ: not NUL-terminated")
	}
	var errs []error
	for i, entry := range strings.Split(body, "\x00") {
		key, value, ok := strings.Cut(entry, "=")
		if !ok || key == "" {
			errs = append(errs, fmt.Errorf("parse environ: entry %d is malformed", i))
			continue
		}
		if _, seen := values[key]; seen {
			errs = append(errs, fmt.Errorf("parse environ: duplicate key %q", key))
		}
		values[key] = value
	}
	return values, errors.Join(errs...)
}

// CheckCA requires ca.crt to parse as InClusterConfig parses it.
func CheckCA(pem []byte) error {
	if _, err := cert.NewPoolFromBytes(pem); err != nil {
		return fmt.Errorf("parse cluster CA: %w", err)
	}
	return nil
}
