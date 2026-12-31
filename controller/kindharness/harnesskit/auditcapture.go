package harnesskit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
)

const (
	auditDir    = "/var/log/kubernetes"
	activeAudit = "kube-apiserver-audit.log"
)

// CaptureReport records the append-offset boundary of one stable pass.
type CaptureReport struct {
	Files         []string  `json:"files"`
	Anomalies     []string  `json:"anomalies"`
	Inode         string    `json:"inode"`
	Offset        int       `json:"offset"`
	DiscardedTail int       `json:"discardedTailBytes"`
	Passes        int       `json:"passes"`
	CopyStart     time.Time `json:"copyStart"`
	CopyEnd       time.Time `json:"copyEnd"`
}

var errRotated = errors.New("audit log rotated during copy")

// CaptureAudit copies the audit files through the node container into dir/audit.jsonl.
func (t Tools) CaptureAudit(ctx context.Context, node, dir string) (CaptureReport, error) {
	var err error
	for pass := 1; pass <= 3; pass++ {
		var report CaptureReport
		var data []byte
		report, data, err = t.capturePass(ctx, node)
		if errors.Is(err, errRotated) {
			continue
		}
		if err != nil {
			return report, err
		}
		report.Passes = pass
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return report, fmt.Errorf("create capture directory: %w", err)
		}
		return report, WriteFileAtomic(filepath.Join(dir, "audit.jsonl"), data)
	}
	return CaptureReport{Passes: 3}, fmt.Errorf("audit capture unstable after three passes: %w", err)
}

func (t Tools) node(ctx context.Context, node string, args ...string) ([]byte, error) {
	return t.Run(ctx, nil, t.Docker, append([]string{"exec", node}, args...)...)
}

func (t Tools) capturePass(ctx context.Context, node string) (CaptureReport, []byte, error) {
	report := CaptureReport{CopyStart: time.Now().UTC()}
	list := func() ([]string, []string, error) {
		out, err := t.node(ctx, node, "ls", "-1", auditDir)
		if err != nil {
			return nil, nil, err
		}
		ordered, malformed := auditcompare.OrderAuditFiles(lines(out))
		return ordered, malformed, nil
	}
	stat := func() (string, int, error) {
		out, err := t.node(ctx, node, "stat", "-c", "%i %s", path.Join(auditDir, activeAudit))
		if err != nil {
			return "", 0, fmt.Errorf("%w: %v", errRotated, err)
		}
		inode, size, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
		length, err := strconv.Atoi(size)
		return inode, length, err
	}
	files, malformed, err := list()
	if err != nil {
		return report, nil, err
	}
	report.Files, report.Anomalies = files, malformed
	var data bytes.Buffer
	for _, name := range files {
		if name == activeAudit {
			continue
		}
		content, err := t.node(ctx, node, "cat", path.Join(auditDir, name))
		if err != nil {
			return report, nil, fmt.Errorf("%w: %v", errRotated, err)
		}
		data.Write(content)
	}
	if report.Inode, report.Offset, err = stat(); err != nil {
		return report, nil, err
	}
	active, err := t.node(ctx, node, "head", "-c", strconv.Itoa(report.Offset), path.Join(auditDir, activeAudit))
	if err != nil || len(active) != report.Offset {
		return report, nil, fmt.Errorf("%w: short read %d of %d: %v", errRotated, len(active), report.Offset, err)
	}
	complete := active[:bytes.LastIndexByte(active, '\n')+1]
	report.DiscardedTail = len(active) - len(complete)
	data.Write(complete)
	inode, _, err := stat()
	if err != nil {
		return report, nil, err
	}
	after, _, err := list()
	if err != nil {
		return report, nil, err
	}
	if inode != report.Inode || !slices.Equal(files, after) {
		return report, nil, errRotated
	}
	report.CopyEnd = time.Now().UTC()
	return report, data.Bytes(), nil
}
