package settle

import (
	"context"
	"os"
	"runtime"
	"strings"

	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

// Platform is the host the evidence calibrates; it is not a universal worst case.
type Platform struct {
	OS            string `json:"hostOS"`
	Arch          string `json:"hostArch"`
	CPUs          int    `json:"cpuCount"`
	LoadAverage   string `json:"loadAverage"`
	DockerVersion string `json:"dockerServerVersion"`
	Rootless      bool   `json:"rootless"`
	RuntimeClass  string `json:"runtimeClass"`
	NodeImage     string `json:"nodeImage"`
	KindVersion   string `json:"kindVersion"`
}

// DetectPlatform records the measuring host.
func DetectPlatform(ctx context.Context, tools harnesskit.Tools) (Platform, error) {
	p := Platform{OS: runtime.GOOS, Arch: runtime.GOARCH, CPUs: runtime.NumCPU(), RuntimeClass: "linux"}
	version, err := tools.DockerOut(ctx, "version", "--format", "{{.Server.Version}}")
	if err != nil {
		return p, err
	}
	p.DockerVersion = strings.Join(version, " ")
	info, err := tools.DockerOut(ctx, "info", "--format", "{{.Name}}|{{.OperatingSystem}}|{{.SecurityOptions}}")
	if err != nil {
		return p, err
	}
	text := strings.ToLower(strings.Join(info, " "))
	p.Rootless = strings.Contains(text, "name=rootless")
	switch {
	case strings.Contains(text, "colima"):
		p.RuntimeClass = "colima"
	case strings.Contains(text, "docker desktop"):
		p.RuntimeClass = "docker-desktop"
	}
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		p.LoadAverage = strings.TrimSpace(string(raw))
	} else if out, err := tools.Run(ctx, nil, "sysctl", "-n", "vm.loadavg"); err == nil {
		p.LoadAverage = strings.TrimSpace(string(out))
	}
	return p, nil
}
