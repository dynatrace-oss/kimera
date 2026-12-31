package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/dynatrace-oss/kimera/controller/kindharness/writeinventory"
)

// runInventoryWrites verifies the controller write inventory, or regenerates it with -write.
func runInventoryWrites(_ context.Context, a *app, args []string) error {
	flags := flag.NewFlagSet("inventory-writes", flag.ContinueOnError)
	write := flags.Bool("write", false, "regenerate the checked-in manifest")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}
	controller := filepath.Join(a.root, "controller")
	if *write {
		result, err := writeinventory.Generate(controller)
		if err != nil {
			return err
		}
		for path, data := range map[string][]byte{
			writeinventory.ManifestPath: result.YAML,
			writeinventory.SurfacePath:  result.SurfaceYAML,
		} {
			if err := os.WriteFile(filepath.Join(controller, path), data, 0o600); err != nil {
				return fmt.Errorf("write inventory artifact %s: %w", path, err)
			}
		}
		a.logger.Info("write inventory generated", "digest", result.Digest, "clientGoWriteSurface", result.SurfaceDigest)
		return nil
	}
	digest, projection, err := writeinventory.Verify(controller)
	if err != nil {
		return err
	}
	a.logger.Info("write inventory verified", "digest", digest,
		"clientGo", projection.ClientGoModuleContentDigest,
		"controllerRuntime", projection.ControllerRuntimeModuleContentDigest,
		"apiServer", projection.APIServerModuleContentDigest)
	return nil
}
