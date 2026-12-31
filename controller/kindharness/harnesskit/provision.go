package harnesskit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// KindArchivePins is the checksum file below the repository root.
const KindArchivePins = "tools/kind-archives.sha256"

// ProvisionKind returns the verified pinned kind binary, downloading it when absent. The
// system kind on PATH is never used.
func ProvisionKind(ctx context.Context, root, releaseURL, version string) (string, error) {
	name := "kind-" + runtime.GOOS + "-" + runtime.GOARCH
	want, err := archivePin(filepath.Join(root, KindArchivePins), name)
	if err != nil {
		return "", err
	}
	path := filepath.Join(root, "tmp/kind-harness/bin", version, name)
	if err := verifyFile(path, want); !errors.Is(err, fs.ErrNotExist) {
		return path, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", fmt.Errorf("create binary cache: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, releaseURL+"/"+version+"/"+name, nil)
	if err != nil {
		return "", fmt.Errorf("build kind download: %w", err)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return "", fmt.Errorf("download kind: %w", err)
	}
	defer func() { _ = response.Body.Close() }() // read-only body
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download kind: %s", response.Status)
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".download-*")
	if err != nil {
		return "", fmt.Errorf("create download file: %w", err)
	}
	_, copyErr := io.Copy(temp, response.Body)
	if err := errors.Join(copyErr, temp.Chmod(0o755), temp.Close()); err != nil {
		return "", errors.Join(fmt.Errorf("write kind binary: %w", err), os.Remove(temp.Name()))
	}
	if err := verifyFile(temp.Name(), want); err != nil {
		return "", errors.Join(err, os.Remove(temp.Name()))
	}
	if err := os.Rename(temp.Name(), path); err != nil {
		return "", fmt.Errorf("install kind binary: %w", err)
	}
	return path, nil
}

func archivePin(path, name string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read checksum pins: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if fields := strings.Fields(line); len(fields) == 2 && fields[1] == name {
			return fields[0], nil
		}
	}
	return "", fmt.Errorf("no checksum pin for %s", name)
}

func verifyFile(path, want string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }() // read-only
	sum := sha256.New()
	if _, err := io.Copy(sum, file); err != nil {
		return fmt.Errorf("hash %s: %w", path, err)
	}
	if got := hex.EncodeToString(sum.Sum(nil)); got != want {
		return fmt.Errorf("checksum mismatch for %s: got %s want %s", path, got, want)
	}
	return nil
}

// ProvisionNodeImage pulls the pinned node image once and verifies its repository digest.
func (t Tools) ProvisionNodeImage(ctx context.Context, ref string) error {
	repo, digest, ok := strings.Cut(ref, "@")
	if !ok {
		return fmt.Errorf("node image %q is not digest pinned", ref)
	}
	repo, _, _ = strings.Cut(repo, ":")
	if _, err := t.DockerOut(ctx, "image", "inspect", "--format", "{{.Id}}", ref); err != nil {
		if _, err := t.DockerOut(ctx, "pull", ref); err != nil {
			return fmt.Errorf("pull node image: %w", err)
		}
	}
	digests, err := t.DockerOut(ctx, "image", "inspect", "--format", "{{range .RepoDigests}}{{println .}}{{end}}", ref)
	if err != nil {
		return fmt.Errorf("inspect node image: %w", err)
	}
	for _, have := range digests {
		if have == repo+"@"+digest {
			return nil
		}
	}
	return fmt.Errorf("node image digest mismatch: %s not in %v", digest, digests)
}
