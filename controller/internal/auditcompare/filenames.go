package auditcompare

import (
	"regexp"
	"slices"
	"strings"
	"time"
)

// AuditFileClass classifies one name of the audit log directory.
type AuditFileClass string

// Audit file classes.
const (
	FileActive    AuditFileClass = "active"
	FileBackup    AuditFileClass = "backup"
	FileMalformed AuditFileClass = "malformed"
	FileUnrelated AuditFileClass = "unrelated"
)

const (
	auditFilePrefix = "kube-apiserver-audit"
	activeAuditFile = auditFilePrefix + ".log"
	backupLayout    = "2006-01-02T15-04-05.000"
)

var backupName = regexp.MustCompile(`^kube-apiserver-audit-(\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}\.\d{3})\.log$`)

// ClassifyAuditFile classifies a base name as active, parseable backup, malformed or unrelated.
func ClassifyAuditFile(name string) AuditFileClass {
	if !strings.HasPrefix(name, auditFilePrefix) {
		return FileUnrelated
	}
	if name == activeAuditFile {
		return FileActive
	}
	if match := backupName.FindStringSubmatch(name); match != nil {
		if _, err := time.Parse(backupLayout, match[1]); err == nil {
			return FileBackup
		}
	}
	return FileMalformed
}

// OrderAuditFiles returns the capture concatenation order (backups oldest first, malformed,
// active last) and the malformed names to report as evidence anomalies.
func OrderAuditFiles(names []string) (ordered, malformed []string) {
	var backups, active []string
	for _, name := range names {
		switch ClassifyAuditFile(name) {
		case FileBackup:
			backups = append(backups, name)
		case FileMalformed:
			malformed = append(malformed, name)
		case FileActive:
			active = append(active, name)
		}
	}
	slices.Sort(backups)
	slices.Sort(malformed)
	return slices.Concat(backups, malformed, active), malformed
}
