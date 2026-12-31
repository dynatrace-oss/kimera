package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

// buildEnv is the certified module context: every inherited GO variable is dropped except
// cache locations, which do not affect build output.
func buildEnv(arch string) []string {
	env := []string{}
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "GO") && key != "GOCACHE" && key != "GOMODCACHE" && key != "GOPATH" {
			continue
		}
		env = append(env, entry)
	}
	return append(env, "GO111MODULE=on", "GOENV=off", "GOTOOLCHAIN=go1.27.5", "GOWORK=off", "CGO_ENABLED=0", "GOFLAGS=", "GOPROXY=off", "GOOS=linux", "GOARCH="+arch)
}

type imageBuild struct{ key, pkg, binary, dockerfile string }

var imageBuilds = []imageBuild{
	{"probe", "./kindharness/probe", "kimera-probe", "kindharness/image/Dockerfile.probe"},
	{"operator", "./cmd/operator", "kimera-operator", "kindharness/image/Dockerfile.operator"},
}

func imageBuildFor(key string) (imageBuild, error) {
	for _, build := range imageBuilds {
		if build.key == key {
			return build, nil
		}
	}
	return imageBuild{}, fmt.Errorf("unknown image build %q", key)
}

// buildImage compiles one static binary and assembles its scratch image.
func (c *createRun) buildImage(ctx context.Context, build imageBuild, platform string) (string, error) {
	_, arch, _ := strings.Cut(platform, "/")
	dir := filepath.Join(c.rt.Dir, "images", build.key)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create image build directory: %w", err)
	}
	goBuild := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-trimpath", "-o", filepath.Join(dir, build.binary), build.pkg)
	goBuild.Dir, goBuild.Env = filepath.Join(c.root, "controller"), buildEnv(arch)
	if out, err := goBuild.CombinedOutput(); err != nil {
		return "", fmt.Errorf("go build %s: %w: %s", build.pkg, err, out)
	}
	ref := "docker.io/library/kimera-kind-" + build.key + ":" + strings.TrimPrefix(c.name, harnesskit.ClusterPrefix)
	dockerfile := filepath.Join(c.root, "controller", build.dockerfile)
	// Attestations would turn the single-platform image into a multi-manifest index.
	builder := c.tools
	builder.Env = append(slices.Clone(builder.Env), "BUILDX_NO_DEFAULT_ATTESTATIONS=1")
	if _, err := builder.DockerOut(ctx, "build", "--pull=false", "--platform", platform, "-t", ref, "-f", dockerfile, dir); err != nil {
		return "", err
	}
	built, err := c.tools.DockerOut(ctx, "image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", ref)
	if err != nil {
		return "", err
	}
	if got := strings.Join(built, " "); got != platform {
		return "", fmt.Errorf("built image %s is %s, nodes are %s", ref, got, platform)
	}
	return ref, nil
}

// loadBuiltImage builds one image, loads it and digest-pins it on every node.
func (c *createRun) loadBuiltImage(ctx context.Context, build imageBuild, platform string, nodes []string) (harnesskit.Image, error) {
	ref, err := c.buildImage(ctx, build, platform)
	if err != nil {
		return harnesskit.Image{}, err
	}
	if err := c.tools.LoadImage(ctx, c.name, ref, filepath.Join(c.rt.Dir, "images", build.key+".tar")); err != nil {
		return harnesskit.Image{}, err
	}
	image := harnesskit.Image{Ref: ref, Platform: platform}
	for _, node := range nodes {
		digest, err := c.tools.NodeDigest(ctx, node, ref)
		if err != nil {
			return harnesskit.Image{}, fmt.Errorf("node %s: %w", node, err)
		}
		if image.Digest != "" && digest != image.Digest {
			return harnesskit.Image{}, fmt.Errorf("node %s imported %s as %s, others %s", node, ref, digest, image.Digest)
		}
		image.Digest = digest
	}
	repo, _, _ := strings.Cut(ref, ":")
	image.DigestRef = repo + "@" + image.Digest
	for _, node := range nodes {
		if err := c.tools.TagDigest(ctx, node, ref, image.DigestRef); err != nil {
			return harnesskit.Image{}, err
		}
	}
	if _, err := c.tools.DockerOut(ctx, "image", "rm", ref); err != nil {
		c.logger.Warn("remove host build image", "error", err)
	}
	return image, nil
}

func (c *createRun) imagePlatform(ctx context.Context, nodeImage string) (string, error) {
	platformLines, err := c.tools.DockerOut(ctx, "image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", nodeImage)
	if err != nil {
		return "", err
	}
	return strings.Join(platformLines, ""), nil
}

// loadImages builds for the node image architecture, loads and digest-pins on every node.
func (c *createRun) loadImages(ctx context.Context) error {
	platform, err := c.imagePlatform(ctx, c.version.NodeImage)
	if err != nil {
		return err
	}
	nodes, err := c.tools.Nodes(ctx, c.name)
	if err != nil {
		return err
	}
	images := map[string]harnesskit.Image{}
	for _, build := range imageBuilds {
		image, err := c.loadBuiltImage(ctx, build, platform, nodes)
		if err != nil {
			return err
		}
		images[build.key] = image
	}
	return c.rt.UpdateState(func(s *harnesskit.State) error {
		s.Images = images
		s.Mark(harnesskit.PhaseImagesLoaded)
		return nil
	})
}

// runBuildOperator rebuilds and reloads only the operator image of a selected runtime.
func runBuildOperator(ctx context.Context, a *app, args []string) error {
	flags := flag.NewFlagSet("build-operator", flag.ContinueOnError)
	rt, name, err := a.selected(flags, args)
	if err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("build-operator rejects positional argument %q", flags.Arg(0))
	}
	state, err := rt.LoadState()
	if err != nil {
		return err
	}
	if state.NodeImage == "" {
		return fmt.Errorf("runtime %s has no node image record", name)
	}
	if state.OperatorImage != "" || state.Phases[harnesskit.PhaseInstalled] != "" {
		return fmt.Errorf("runtime %s already installed an operator image", name)
	}
	tools, err := a.tools(ctx, rt, name)
	if err != nil {
		return err
	}
	run := &createRun{app: a, rt: rt, name: name, tools: tools}
	platform, err := run.imagePlatform(ctx, state.NodeImage)
	if err != nil {
		return err
	}
	nodes, err := tools.Nodes(ctx, name)
	if err != nil {
		return err
	}
	build, err := imageBuildFor("operator")
	if err != nil {
		return err
	}
	image, err := run.loadBuiltImage(ctx, build, platform, nodes)
	if err != nil {
		return err
	}
	return rt.UpdateState(func(s *harnesskit.State) error {
		if s.Images == nil {
			s.Images = map[string]harnesskit.Image{}
		}
		s.Images["operator"] = image
		return nil
	})
}
