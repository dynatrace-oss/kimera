package auditcompare

// Violation and anomaly classes.
const (
	ClassV1 = "V1" // matrix-unauthorized and allowed
	ClassV2 = "V2" // matrix-unauthorized, denied, not expected
	ClassV3 = "V3" // matrix-authorized, denied, not expected
	ClassV4 = "V4" // non-resource request outside the discovery allowlist
	ClassV5 = "V5" // hard-denial overlay

	ClassUnmatchedSSARDenial     = "unmatched-ssar-denial"
	ClassUnmatchedVAPDenial      = "unmatched-vap-denial"
	ClassIndeterminateSSAR       = "indeterminate-ssar-evaluation"
	ClassSSARPolicyIntegrity     = "ssar-policy-integrity"
	ClassExpectedEnforcement     = "expected-enforcement-denial"
	ClassExpectedAdmissionDenial = "expected-admission-denial"
)

// Report verdicts.
const (
	VerdictPass = "pass"
	VerdictFail = "fail"
)

// Finding is one violation or anomaly with its full event evidence.
type Finding struct {
	Class string     `json:"class"`
	Event AuditEvent `json:"event"`
}

// ExpectedDenial is one denial consumed by a ledger entry.
type ExpectedDenial struct {
	Class              string     `json:"class"`
	EntryID            string     `json:"entryID"`
	ClockMarginSeconds int        `json:"clockMargin"`
	Event              AuditEvent `json:"event"`
}

// RuleRef is one (identity, role, permission) tuple of the matrix.
type RuleRef struct {
	Identity string `json:"identity"`
	Role     string `json:"role"`
	APIGroup string `json:"apiGroup"`
	Resource string `json:"resource"`
	Verb     string `json:"verb"`
}

// UnmatchedEntry is a ledger expectation that did not fire as often as declared.
type UnmatchedEntry struct {
	ID        string `json:"id"`
	MatchType string `json:"matchType"`
	// Remaining is the unconsumed count of an exact entry; 0 for a window entry.
	Remaining int `json:"remaining"`
}

// ScaffoldingStats counts harness-attributed in-scope calls.
type ScaffoldingStats struct {
	Events     int `json:"events"`
	Violations int `json:"violations"`
}

// Stats is the informational part of the report.
type Stats struct {
	Identities       map[string]map[string]int `json:"identities"`
	OutOfScope       int                       `json:"outOfScope"`
	RevokerEvents    int                       `json:"revokerEvents"`
	Discovery        int                       `json:"discovery"`
	Neutral          int                       `json:"neutral"`
	Undetermined     int                       `json:"undetermined"`
	OpenWatch        int                       `json:"openWatch"`
	Truncated        int                       `json:"truncated"`
	Panic            int                       `json:"panic"`
	DuplicateAuditID int                       `json:"duplicateAuditID"`
	Scaffolding      ScaffoldingStats          `json:"scaffolding"`
	// EvidenceAnomalies names malformed audit files of the capture.
	EvidenceAnomalies []string `json:"evidenceAnomalies"`
}

// Report is the content of audit-comparison.json.
type Report struct {
	Verdict                string           `json:"verdict"`
	Violations             []Finding        `json:"violations"`
	Anomalies              []Finding        `json:"anomalies"`
	ExercisedRules         []RuleRef        `json:"exercisedRules"`
	DormantRules           []RuleRef        `json:"dormantRules"`
	ExpectedDenials        []ExpectedDenial `json:"expectedDenials"`
	UnmatchedLedgerEntries []UnmatchedEntry `json:"unmatchedLedgerEntries"`
	LedgerIntegrityErrors  []string         `json:"ledgerIntegrityErrors"`
	Stats                  Stats            `json:"stats"`
	AuditHealth            HealthVerdict    `json:"auditHealth"`
}
