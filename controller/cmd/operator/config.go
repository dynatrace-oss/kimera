package main

import (
	"fmt"
	"os"
	"time"

	"github.com/dynatrace-oss/kimera/controller/approval"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
)

const maxTrustBundleBytes = 1024 * 1024

func loadOperatorConfig(args []string, getenv func(string) string) (operatorconfig.Config, error) {
	cfg, err := operatorconfig.Load(args, getenv)
	if err != nil {
		return operatorconfig.Config{}, fmt.Errorf("load operator configuration: %w", err)
	}
	return cfg, nil
}

func verifierFromFile(path string, nonces approval.NonceLookup, clock func() time.Time) (*approval.Verifier, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read trust bundle metadata: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxTrustBundleBytes {
		return nil, fmt.Errorf("read trust bundle: %w: file shape outside bound", approval.ErrInvalidBundle)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read trust bundle: %w", err)
	}
	verifier, err := approval.NewVerifier(data, nonces, clock)
	if err != nil {
		return nil, fmt.Errorf("load trust bundle: %w", err)
	}
	return verifier, nil
}
