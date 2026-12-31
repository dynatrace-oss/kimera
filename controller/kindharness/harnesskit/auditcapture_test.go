package harnesskit

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// The shim maps in-container paths onto a local directory and appends to the active file
// while it is copied, which must not leak past the recorded boundary.
func TestCaptureAuditOrdersBackupsAndBoundsActiveFile(t *testing.T) {
	logs, bin, out := t.TempDir(), t.TempDir(), t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(logs, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("kube-apiserver-audit-2026-01-02T03-04-05.000.log", "b2\n")
	write("kube-apiserver-audit-2026-01-01T00-00-00.000.log", "b1\n")
	write("kube-apiserver-audit.log", "a1\na2-partial")
	write("kube-apiserver-audit.log.1", "bad\n")
	docker := shim(t, bin, "docker", `shift 2; cmd=$1; shift
case $cmd in
ls) ls -1 `+logs+`;;
cat) cat `+logs+`/"$(basename "$1")";;
stat) f=`+logs+`/"$(basename "${@: -1}")"; echo "7 $(wc -c <"$f" | tr -d ' ')";;
head) f=`+logs+`/"$(basename "$3")"; head -c "$2" "$f"; printf '\nlate\n' >>"$f";;
esac`)
	report, err := Tools{Docker: docker, Env: os.Environ()}.CaptureAudit(context.Background(), "node", out)
	if err != nil {
		t.Fatal(err)
	}
	combined, err := os.ReadFile(filepath.Join(out, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if string(combined) != "b1\nb2\nbad\na1\n" {
		t.Fatalf("capture %q", combined)
	}
	if report.DiscardedTail != len("a2-partial") || len(report.Anomalies) != 1 || report.Passes != 1 {
		t.Fatalf("report %+v", report)
	}
}
