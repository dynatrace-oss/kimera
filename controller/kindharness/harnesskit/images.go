package harnesskit

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

func imageRows(listing []byte, ref string) [][]string {
	rows := [][]string{}
	for _, line := range lines(listing) {
		if fields := strings.Fields(line); len(fields) >= 3 && fields[0] == ref {
			rows = append(rows, fields)
		}
	}
	return rows
}

// SelectDigest requires exactly one row for the imported tag reference.
func SelectDigest(listing []byte, ref string) (string, error) {
	rows := imageRows(listing, ref)
	if len(rows) != 1 || !strings.HasPrefix(rows[0][2], "sha256:") {
		return "", fmt.Errorf("want exactly one row for %s, got %d:\n%s", ref, len(rows), listing)
	}
	return rows[0][2], nil
}

// VerifyDigestRef requires one digest-reference row whose target digest equals its suffix.
func VerifyDigestRef(listing []byte, digestRef string) error {
	got, err := SelectDigest(listing, digestRef)
	if err != nil {
		return err
	}
	if _, want, _ := strings.Cut(digestRef, "@"); got != want {
		return fmt.Errorf("digest reference %s resolves to %s:\n%s", digestRef, got, listing)
	}
	return nil
}

// Nodes lists the internal node containers of a cluster.
func (t Tools) Nodes(ctx context.Context, cluster string) ([]string, error) {
	out, err := t.Run(ctx, nil, t.Kind, "get", "nodes", "--name", cluster)
	if err != nil {
		return nil, err
	}
	nodes := lines(out)
	labelled, err := t.DockerOut(ctx, "ps", "--filter", "label="+clusterLabel+"="+cluster, "--format", "{{.Names}}")
	if err != nil {
		return nil, err
	}
	slices.Sort(nodes)
	slices.Sort(labelled)
	if !slices.Equal(nodes, labelled) {
		return nil, fmt.Errorf("node sets disagree: kind %v docker %v", nodes, labelled)
	}
	return nodes, nil
}

// LoadImage loads a locally built image, falling back to an archive for containerd stores.
func (t Tools) LoadImage(ctx context.Context, cluster, ref, archive string) error {
	_, direct := t.Run(ctx, nil, t.Kind, "load", "docker-image", ref, "--name", cluster)
	if direct == nil {
		return nil
	}
	if _, err := t.DockerOut(ctx, "save", "-o", archive, ref); err != nil {
		return fmt.Errorf("load %s: direct %v; save: %w", ref, direct, err)
	}
	if _, err := t.Run(ctx, nil, t.Kind, "load", "image-archive", archive, "--name", cluster); err != nil {
		return fmt.Errorf("load %s: direct %v; archive: %w", ref, direct, err)
	}
	return nil
}

func (t Tools) nodeImages(ctx context.Context, node string) ([]byte, error) {
	return t.Run(ctx, nil, t.Docker, "exec", node, "ctr", "-n", "k8s.io", "images", "ls")
}

// NodeDigest reads the imported digest of one tag reference on a node.
func (t Tools) NodeDigest(ctx context.Context, node, ref string) (string, error) {
	listing, err := t.nodeImages(ctx, node)
	if err != nil {
		return "", err
	}
	return SelectDigest(listing, ref)
}

// TagDigest creates the digest reference on a node, verifies it and waits for the CRI
// reference cache, which the kubelet resolves through.
func (t Tools) TagDigest(ctx context.Context, node, ref, digestRef string) error {
	if _, err := t.DockerOut(ctx, "exec", node, "ctr", "-n", "k8s.io", "images", "tag", ref, digestRef); err != nil {
		return fmt.Errorf("tag %s on %s: %w", digestRef, node, err)
	}
	listing, err := t.nodeImages(ctx, node)
	if err != nil {
		return err
	}
	if err := VerifyDigestRef(listing, digestRef); err != nil {
		return fmt.Errorf("node %s: %w", node, err)
	}
	return Poll(ctx, 30*time.Second, time.Second, func(ctx context.Context) (bool, error) {
		out, err := t.Run(ctx, nil, t.Docker, "exec", node, "crictl", "images", "-o", "json")
		if err != nil {
			return false, err
		}
		var list struct {
			Images []struct {
				RepoDigests []string `json:"repoDigests"`
			} `json:"images"`
		}
		if err := json.Unmarshal(out, &list); err != nil {
			return true, fmt.Errorf("decode crictl images: %w", err)
		}
		for _, image := range list.Images {
			if slices.Contains(image.RepoDigests, digestRef) {
				return true, nil
			}
		}
		return false, fmt.Errorf("node %s: CRI does not list %s: %s", node, digestRef, out)
	})
}
