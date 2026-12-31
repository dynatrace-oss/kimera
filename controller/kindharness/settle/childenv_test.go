package settle

import (
	"os"
	"os/exec"
	"testing"
)

func TestProbeChildEnvironmentControl(t *testing.T) {
	if os.Args[len(os.Args)-1] == "env-child" {
		if _, err := PreflightEnv(os.Environ()); err != nil {
			_, _ = os.Stderr.WriteString(err.Error())
			os.Exit(3)
		}
		os.Exit(0)
	}
	got, err := PreflightEnv([]string{})
	if err != nil || got.ChildEnvKeys == nil || len(got.ChildEnvKeys) != 0 || got.KubeFeatureEnvKeys == nil || len(got.KubeFeatureEnvKeys) != 0 {
		t.Fatalf("%+v %v", got, err)
	}
	for _, entry := range []string{"KUBE_FEATURE_WatchListClient=false", "HTTPS_PROXY=x", "UNRELATED=1", "EMPTY="} {
		if _, err := PreflightEnv([]string{entry}); err == nil {
			t.Errorf("%s accepted", entry)
		}
	}
	t.Setenv("KIMERA_PARENT_ONLY", "1")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := ProbeCommand(self, "-test.run=^TestProbeChildEnvironmentControl$", "env-child")
	if cmd.Env == nil || len(cmd.Env) != 0 {
		t.Fatalf("env %v", cmd.Env)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child saw inherited keys: %v %s", err, out)
	}
	inherit := exec.Command(self, "-test.run=^TestProbeChildEnvironmentControl$", "env-child")
	if err := inherit.Run(); err == nil {
		t.Fatal("preflight accepted an inherited environment")
	}
}
