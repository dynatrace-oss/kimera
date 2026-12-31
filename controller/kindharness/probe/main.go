// Command probe is the in-pod test binary of the kind harness. No subcommand writes a
// token, JWT segment, signature or Authorization header to stdout or stderr.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	exitNoFile  = 3
	userAgent   = "kimera-kindharness-probe/v1"
	accountDir  = "/var/run/secrets/kubernetes.io/serviceaccount"
	dialTimeout = 3 * time.Second
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return fail(stderr, "usage: probe serve|connect|http-get|api-probe|token-claims|sleep|echo")
	}
	switch {
	case args[0] == "serve" && len(args) == 2:
		return serve(args[1], stderr)
	case args[0] == "connect" && len(args) == 2:
		conn, err := net.DialTimeout("tcp", args[1], dialTimeout)
		if err != nil {
			return fail(stderr, "connect failed: "+err.Error())
		}
		_ = conn.Close() // reachability only
		_, _ = fmt.Fprintln(stdout, "connected")
		return 0
	case args[0] == "http-get" && len(args) == 2:
		return httpGet(args[1], stdout, stderr)
	case args[0] == "api-probe" && len(args) == 2:
		return apiProbe(args[1], stdout, stderr)
	case args[0] == "token-claims" && len(args) == 2:
		return tokenClaims(args[1], stdout, stderr)
	case args[0] == "echo" && len(args) == 2:
		_, _ = fmt.Fprintln(stdout, args[1])
		return 0
	case args[0] == "sleep" && len(args) == 2:
		duration, err := time.ParseDuration(args[1])
		if err != nil {
			return fail(stderr, "bad duration")
		}
		time.Sleep(duration)
		return 0
	}
	return fail(stderr, "unknown subcommand or arity")
}

func fail(stderr io.Writer, message string) int {
	_, _ = fmt.Fprintln(stderr, message)
	return 1
}

// serve listens on the wildcard address.
func serve(port string, stderr io.Writer) int {
	listener, err := net.Listen("tcp", ":"+port)
	if err != nil {
		return fail(stderr, "listen failed: "+err.Error())
	}
	server := &http.Server{ReadHeaderTimeout: dialTimeout, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok\n")
	})}
	return fail(stderr, server.Serve(listener).Error())
}

func httpGet(url string, stdout, stderr io.Writer) int {
	client := &http.Client{Timeout: dialTimeout}
	response, err := client.Get(url)
	if err != nil {
		return fail(stderr, "get failed: "+err.Error())
	}
	_ = response.Body.Close() // status only
	_, _ = fmt.Fprintln(stdout, response.StatusCode)
	return 0
}

// apiProbe lists pods (expected allowed) and attempts a create (expected denied) with the
// pod's projected token, printing status codes only.
func apiProbe(namespace string, stdout, stderr io.Writer) int {
	token, err := os.ReadFile(accountDir + "/token")
	if err != nil {
		return fail(stderr, "token unavailable")
	}
	ca, err := os.ReadFile(accountDir + "/ca.crt")
	if err != nil {
		return fail(stderr, "ca unavailable")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return fail(stderr, "ca unparsable")
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	base := "https://" + net.JoinHostPort(os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")) + "/api/v1/namespaces/" + namespace + "/pods"
	pod := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"kimera-probe-denied"},"spec":{"containers":[{"name":"c","image":"denied"}]}}`
	results := map[string]int{}
	for _, call := range []struct{ name, method, body string }{{"list", http.MethodGet, ""}, {"create", http.MethodPost, pod}} {
		request, err := http.NewRequestWithContext(context.Background(), call.method, base, strings.NewReader(call.body))
		if err != nil {
			return fail(stderr, "request build failed")
		}
		request.Header.Set("Authorization", "Bearer "+string(token))
		request.Header.Set("User-Agent", userAgent)
		if call.body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response, err := client.Do(request)
		if err != nil {
			return fail(stderr, call.name+" transport failed")
		}
		_ = response.Body.Close() // status only
		results[call.name] = response.StatusCode
	}
	_, _ = fmt.Fprintf(stdout, "list=%d create=%d\n", results["list"], results["create"])
	return 0
}

type claims struct {
	Audience           []string `json:"aud"`
	Issuer             string   `json:"iss"`
	Subject            string   `json:"sub"`
	NotBefore          int64    `json:"nbf"`
	IssuedAt           int64    `json:"iat"`
	Expiry             int64    `json:"exp"`
	JTIPresent         bool     `json:"jtiPresent"`
	Namespace          string   `json:"namespace"`
	ServiceAccountName string   `json:"serviceAccountName"`
	ServiceAccountUID  string   `json:"serviceAccountUID"`
	PodName            string   `json:"podName"`
	PodUID             string   `json:"podUID"`
	NodeName           string   `json:"nodeName"`
	WarnAfter          int64    `json:"warnAfter"`
}

type object struct {
	Name string `json:"name"`
	UID  string `json:"uid"`
}

// tokenClaims decodes in process; errors are static so no input byte is echoed.
func tokenClaims(path string, stdout, stderr io.Writer) int {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		_, _ = fmt.Fprintln(stderr, "token file absent")
		return exitNoFile
	}
	if err != nil {
		return fail(stderr, "token unreadable")
	}
	parts := strings.Split(strings.TrimSpace(string(raw)), ".")
	if len(parts) != 3 {
		return fail(stderr, "token is not a compact JWS")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fail(stderr, "token payload encoding invalid")
	}
	var in struct {
		Audience  []string `json:"aud"`
		Issuer    string   `json:"iss"`
		Subject   string   `json:"sub"`
		NotBefore int64    `json:"nbf"`
		IssuedAt  int64    `json:"iat"`
		Expiry    int64    `json:"exp"`
		JTI       string   `json:"jti"`
		Kube      struct {
			Namespace      string `json:"namespace"`
			ServiceAccount object `json:"serviceaccount"`
			Pod            object `json:"pod"`
			Node           object `json:"node"`
			WarnAfter      int64  `json:"warnafter"`
		} `json:"kubernetes.io"`
	}
	if err := json.Unmarshal(payload, &in); err != nil {
		return fail(stderr, "token payload is not JSON")
	}
	encoded, err := json.Marshal(claims{
		Audience: in.Audience, Issuer: in.Issuer, Subject: in.Subject, NotBefore: in.NotBefore, IssuedAt: in.IssuedAt, Expiry: in.Expiry,
		JTIPresent: in.JTI != "", Namespace: in.Kube.Namespace, ServiceAccountName: in.Kube.ServiceAccount.Name, ServiceAccountUID: in.Kube.ServiceAccount.UID,
		PodName: in.Kube.Pod.Name, PodUID: in.Kube.Pod.UID, NodeName: in.Kube.Node.Name, WarnAfter: in.Kube.WarnAfter,
	})
	if err != nil {
		return fail(stderr, "claims encoding failed")
	}
	_, _ = fmt.Fprintln(stdout, string(encoded))
	return 0
}
