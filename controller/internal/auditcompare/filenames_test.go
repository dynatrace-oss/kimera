package auditcompare

import (
	"slices"
	"testing"
)

func TestAuditFileClassification(t *testing.T) {
	cases := map[string]AuditFileClass{
		"kube-apiserver-audit.log":                            FileActive,
		"kube-apiserver-audit-2026-01-02T03-04-05.000.log":    FileBackup,
		"kube-apiserver-audit-x.log":                          FileMalformed,
		"kube-apiserver-audit-2026-13-02T03-04-05.000.log":    FileMalformed,
		"kube-apiserver-audit-2026-01-02T03-04-05.000.log.gz": FileMalformed,
		"kube-apiserver-audit.log.1":                          FileMalformed,
		"kube-apiserver.log":                                  FileUnrelated,
		"x-kube-apiserver-audit.log":                          FileUnrelated,
	}
	for name, want := range cases {
		if got := ClassifyAuditFile(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	ordered, malformed := OrderAuditFiles([]string{
		"kube-apiserver-audit.log", "kube-apiserver-audit.log.1", "kube-apiserver-audit-2026-01-02T03-04-05.000.log",
		"other", "kube-apiserver-audit-2025-01-02T03-04-05.000.log",
	})
	want := []string{"kube-apiserver-audit-2025-01-02T03-04-05.000.log", "kube-apiserver-audit-2026-01-02T03-04-05.000.log", "kube-apiserver-audit.log.1", "kube-apiserver-audit.log"}
	if !slices.Equal(ordered, want) || !slices.Equal(malformed, []string{"kube-apiserver-audit.log.1"}) {
		t.Errorf("ordered = %v malformed = %v", ordered, malformed)
	}
}
