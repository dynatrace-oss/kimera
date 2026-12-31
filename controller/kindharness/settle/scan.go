package settle

import (
	"fmt"
	"time"
)

// TrialScan is every raw input of one trial's recomputed judgment.
type TrialScan struct {
	Plan         Plan
	Minor        string
	TrialID      string
	Assigned     []string
	Noisy        bool
	NoiseWrites  int
	ProbeExit    string
	T0           int64
	Persist      PersistResult
	ReadyPresent bool
	JournalBytes []byte
	QueriesRaw   []byte
	EnvRaw       []byte
	AuthzRaw     []byte
	Events       []Observation
}

// ScanTrial recomputes one trial judgment, censoring and pin input from raw inputs only.
// Measurement and evidence validation share it, so both derive byte-identical verdicts.
func ScanTrial(scan TrialScan) (Judgement, bool, time.Duration) {
	reasons := []string{}
	if !scan.ReadyPresent {
		if scan.ProbeExit != "" && scan.ProbeExit != "signal: killed" {
			reasons = append(reasons, "probe exited before ready: "+scan.ProbeExit)
		} else {
			reasons = append(reasons, fmt.Sprintf("probe not ready within %s", readyBound))
		}
	}
	if scan.ProbeExit == "" {
		reasons = append(reasons, fmt.Sprintf("probe not reaped within %s: death unproven", reapBound))
	} else if scan.ProbeExit != "signal: killed" {
		reasons = append(reasons, fmt.Sprintf("probe did not die by SIGKILL: %v", scan.ProbeExit))
	}
	if scan.Persist == (PersistResult{}) {
		reasons = append(reasons, "journal pipe did not reach EOF")
	}
	if !scan.Persist.Durable() {
		reasons = append(reasons, fmt.Sprintf("journal not durable: %+v", scan.Persist))
	}
	if scan.Noisy && scan.NoiseWrites == 0 {
		reasons = append(reasons, "noise load produced no write")
	}
	var env ChildEnvRecord
	envErr := DecodeStrictJSON(scan.EnvRaw, &env)
	if envErr != nil || len(env.ChildEnvKeys) != 0 {
		reasons = append(reasons, fmt.Sprintf("child environment record: %v %v", env.ChildEnvKeys, envErr))
	}
	early := Judgement{Reasons: reasons, Coverage: map[string]*ShapeCoverage{}, Delays: map[string][]int64{}, HTTPStatuses: map[int64]int{}}
	journal, err := ParseJournal(scan.JournalBytes, scan.TrialID, scan.Plan.Declarations())
	if err != nil {
		early.Reasons = append(early.Reasons, fmt.Sprintf("journal corruption: %v", err))
		return early, false, 0
	}
	queries, err := readQueriesBytes(scan.QueriesRaw)
	if err != nil {
		early.Reasons = append(early.Reasons, fmt.Sprintf("query records: %v", err))
		return early, false, 0
	}
	for _, reason := range validateAuthorizationRecords(scan.AuthzRaw, scan.Plan) {
		early.Reasons = append(early.Reasons, "authorization preflight: "+reason)
	}
	verdict := Judge(TrialEvidence{Plan: scan.Plan, Assigned: scan.Assigned, Minor: scan.Minor, T0: scan.T0, Journal: journal, Queries: queries, Events: scan.Events})
	verdict.Reasons = append(early.Reasons, verdict.Reasons...)
	sampler := Sampler{T0: scan.T0}
	for _, event := range scan.Events {
		sampler.Observe(event.FirstSeen)
	}
	censored, pinInput := sampler.Close(verdict.WatchesEnded)
	return verdict, censored, pinInput
}
