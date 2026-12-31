package harnesskit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Suite is the shared context of one kind test binary.
type Suite struct {
	Root    string
	Runtime Runtime
	Admin   *Clients
	Tools   Tools
}

// OpenSuite binds the live cluster; a missing cluster or state is a failure, never a skip.
func OpenSuite() (*Suite, error) {
	root, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("resolve working directory: %w", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(root, "controller", "go.mod")); err == nil {
			break
		}
		if filepath.Dir(root) == root {
			return nil, errors.New("repository root not found")
		}
		root = filepath.Dir(root)
	}
	name, err := ResolveCluster(root, "", os.Getenv("CLUSTER"))
	if err != nil {
		return nil, fmt.Errorf("kind suite needs a live cluster, run make test-kind-create: %w", err)
	}
	rt := RuntimeFor(root, name)
	admin, err := rt.AdminClients()
	if err != nil {
		return nil, err
	}
	kind, err := filepath.Glob(filepath.Join(root, "tmp/kind-harness/bin/*/kind-*"))
	if err != nil || len(kind) != 1 {
		return nil, fmt.Errorf("pinned kind binary not provisioned: %v %v", kind, err)
	}
	return &Suite{Root: root, Runtime: rt, Admin: admin, Tools: Tools{Kind: kind[0], Docker: "docker", Env: ChildEnv(os.Environ(), rt.Kubeconfig(), name)}}, nil
}

// State loads the current runtime state.
func (s *Suite) State() (*State, error) { return s.Runtime.LoadState() }

// Poll runs check every interval until it reports done or the bound expires.
func Poll(ctx context.Context, bound, interval time.Duration, check func(context.Context) (bool, error)) error {
	ctx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var last error
	for {
		done, err := check(ctx)
		if done {
			return err
		}
		if ctx.Err() == nil || last == nil {
			last = err
		}
		select {
		case <-ctx.Done():
			return errors.Join(fmt.Errorf("condition not met within %s", bound), last)
		case <-ticker.C:
		}
	}
}
