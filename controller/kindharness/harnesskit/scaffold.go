package harnesskit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"k8s.io/client-go/rest"

	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
)

// ControllerUser is the controller identity the scaffolding authenticates as.
const ControllerUser = "system:serviceaccount:kimera-system:kimera-controller"

// ControllerClients builds clients from the refreshed scaffolding token.
func (r Runtime) ControllerClients() (*Clients, error) {
	admin, err := r.AdminConfig()
	if err != nil {
		return nil, err
	}
	token, err := os.ReadFile(filepath.Join(r.Dir, "controller-token"))
	if err != nil {
		return nil, fmt.Errorf("controller token missing, run harnessctl refresh-controller-token: %w", err)
	}
	config := rest.AnonymousClientConfig(admin)
	config.BearerToken, config.UserAgent, config.QPS, config.Burst = string(token), ScaffoldingUserAgent, 50, 100
	return NewClients(config)
}

// SuiteDeadline enforces the shared scaffolding deadline of both suite packages.
func (r Runtime) SuiteDeadline(now time.Time) (time.Time, error) {
	state, err := r.LoadState()
	if err != nil {
		return time.Time{}, err
	}
	meta := state.ControllerTokenMetadata
	if meta == nil {
		return time.Time{}, errors.New("no scaffolding token: run harnessctl refresh-controller-token")
	}
	deadline, errDeadline := time.Parse(time.RFC3339, meta.SuiteDeadline)
	expires, errExpires := time.Parse(time.RFC3339, meta.ExpiresAt)
	if err := errors.Join(errDeadline, errExpires); err != nil {
		return time.Time{}, fmt.Errorf("parse token metadata: %w", err)
	}
	if !now.Before(deadline) || expires.Sub(now) < 42*time.Minute {
		return time.Time{}, errors.New("scaffolding token too old: run harnessctl refresh-controller-token")
	}
	return deadline, nil
}

// Ledger returns the append-only negative-expectation writer of this runtime.
func (r Runtime) Ledger(admin *Clients, admissionDir string) (*auditcompare.LedgerWriter, error) {
	inventory, err := auditcompare.ParseAdmissionInventory(admissionDir)
	if err != nil {
		return nil, err
	}
	probe := func(ctx context.Context) (string, time.Duration, error) {
		observation, err := ProbeClock(ctx, admin.Config)
		if err != nil {
			return "", 0, err
		}
		return observation.ServerDate.UTC().Format(http.TimeFormat), observation.RoundTrip, nil
	}
	return auditcompare.NewLedgerWriter(r.Artifact("negative-expectations.jsonl"), inventory, probe), nil
}

// RecordRun remembers a suite ValidationRun UID for the cleanup scan.
func (r Runtime) RecordRun(uid string) error {
	line, err := json.Marshal(map[string]string{"uid": uid})
	if err != nil {
		return fmt.Errorf("encode run record: %w", err)
	}
	file, err := os.OpenFile(r.Artifact("suite-runs.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open suite runs: %w", err)
	}
	_, writeErr := file.Write(append(line, '\n'))
	return errors.Join(writeErr, file.Close())
}

// RunUIDs lists the recorded suite runs.
func (r Runtime) RunUIDs() ([]string, error) {
	raw, err := os.ReadFile(r.Artifact("suite-runs.jsonl"))
	if err != nil {
		return nil, fmt.Errorf("read suite runs: %w", err)
	}
	uids := []string{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var record struct{ UID string }
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			return nil, fmt.Errorf("decode suite run: %w", err)
		}
		uids = append(uids, record.UID)
	}
	return uids, nil
}
