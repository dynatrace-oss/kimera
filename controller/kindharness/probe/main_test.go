package main

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func segment(value string) string { return base64.RawURLEncoding.EncodeToString([]byte(value)) }

func TestRound12HygieneControlTokenClaims(t *testing.T) {
	payload := `{"aud":["a"],"iss":"a","sub":"s","nbf":1,"iat":1,"exp":2,"jti":"secret-jti","email":"leak","kubernetes.io":{"namespace":"n","serviceaccount":{"name":"sa","uid":"u"},"pod":{"name":"p","uid":"pu"},"node":{"name":"w","uid":"nu"},"warnafter":3}}`
	signature := segment("signature-bytes")
	for name, token := range map[string]string{
		"valid":       segment(`{"alg":"RS256","kid":"header-kid"}`) + "." + segment(payload) + "." + signature,
		"bad-payload": segment(`{"alg":"x"}`) + "." + segment("not json secret") + "." + signature,
		"bad-shape":   "onlyonesegment-secret",
	} {
		path := filepath.Join(t.TempDir(), "token")
		if err := os.WriteFile(path, []byte(token), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errs bytes.Buffer
		code := run([]string{"token-claims", path}, &out, &errs)
		text := out.String() + errs.String()
		for _, part := range append(strings.Split(token, "."), "header-kid", "secret-jti", "leak", "secret") {
			if strings.Contains(text, part) {
				t.Fatalf("%s leaked %q: %s", name, part, text)
			}
		}
		if (code == 0) != (name == "valid") {
			t.Fatalf("%s exit %d: %s", name, code, text)
		}
		if name == "valid" {
			want := `{"aud":["a"],"iss":"a","sub":"s","nbf":1,"iat":1,"exp":2,"jtiPresent":true,"namespace":"n","serviceAccountName":"sa","serviceAccountUID":"u","podName":"p","podUID":"pu","nodeName":"w","warnAfter":3}`
			if strings.TrimSpace(out.String()) != want {
				t.Fatalf("claims %s", out.String())
			}
		}
	}
	var out, errs bytes.Buffer
	if code := run([]string{"token-claims", filepath.Join(t.TempDir(), "absent")}, &out, &errs); code != exitNoFile {
		t.Fatalf("absent file exit %d", code)
	}
}
