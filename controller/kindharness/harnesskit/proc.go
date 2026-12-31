package harnesskit

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"
)

// Tools runs the pinned kind binary and docker with a scrubbed environment.
type Tools struct {
	Kind, Docker string
	Env          []string
}

// Run executes one fixed argv without a shell and returns stdout.
func (t Tools) Run(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = t.Env, stdin, &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return stdout.Bytes(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// DockerOut runs docker and returns trimmed non-empty stdout lines.
func (t Tools) DockerOut(ctx context.Context, args ...string) ([]string, error) {
	out, err := t.Run(ctx, nil, t.Docker, args...)
	return lines(out), err
}

func lines(out []byte) []string {
	result := []string{}
	for _, line := range strings.Split(string(out), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			result = append(result, line)
		}
	}
	return result
}
