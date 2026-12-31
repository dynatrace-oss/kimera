package settle

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sync"

	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

const activeAuditLog = "/var/log/kubernetes/kube-apiserver-audit.log"

// AuditTail stamps the first visibility of every complete audit line of one userAgent.
type AuditTail struct {
	userAgent string
	out       io.Writer
	cancel    context.CancelFunc
	cmd       *exec.Cmd
	done      chan struct{}
	live      chan struct{}
	stopped   sync.Once
	stopErr   error

	mu     sync.Mutex
	events []Observation
	err    error
}

// StartAuditTail follows the active audit file, across rotation, inside the node container.
func StartAuditTail(ctx context.Context, tools harnesskit.Tools, node, userAgent string, out io.Writer) (*AuditTail, error) {
	ctx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(ctx, tools.Docker, "exec", node, "tail", "-n", "1", "-F", activeAuditLog)
	cmd.Env = tools.Env
	pipe, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		cancel()
		return nil, fmt.Errorf("start audit tail: %w", err)
	}
	tail := &AuditTail{userAgent: userAgent, out: out, cancel: cancel, cmd: cmd, done: make(chan struct{}), live: make(chan struct{})}
	go tail.read(pipe)
	select {
	case <-tail.live:
		return tail, nil
	case <-tail.done:
		return nil, errors.Join(errors.New("audit tail exited before its first line"), tail.Stop())
	case <-ctx.Done():
		return nil, errors.Join(ctx.Err(), tail.Stop())
	}
}

type stamped struct {
	line []byte
	now  int64
}

// read stamps lines as they arrive; decoding runs apart so it never delays a stamp.
func (t *AuditTail) read(src io.Reader) {
	queue := make(chan stamped, 1<<16)
	decoded := make(chan struct{})
	go func() {
		defer close(decoded)
		for next := range queue {
			if err := t.add(next.line, next.now); err != nil {
				t.fail(err)
			}
		}
	}()
	defer func() {
		close(queue)
		<-decoded
		close(t.done)
	}()
	reader := bufio.NewReaderSize(src, 1<<20)
	var once sync.Once
	for {
		line, err := reader.ReadBytes('\n')
		if err != nil {
			return // an incomplete line was never visible
		}
		now, clockErr := MonoNanos()
		once.Do(func() { close(t.live) })
		if clockErr != nil {
			t.fail(clockErr)
			continue
		}
		queue <- stamped{line, now}
	}
}

func (t *AuditTail) fail(err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.err = errors.Join(t.err, err)
}

func (t *AuditTail) add(line []byte, now int64) error {
	if !bytes.Contains(line, []byte(t.userAgent)) {
		return nil
	}
	events, err := auditcompare.DecodeEvents(bytes.NewReader(line))
	if err != nil {
		return fmt.Errorf("decode audit line: %w", err)
	}
	record, err := json.Marshal(map[string]any{"firstSeenMonoNanos": now, "event": json.RawMessage(bytes.TrimSpace(line))})
	if err != nil {
		return fmt.Errorf("encode audit record: %w", err)
	}
	if _, err := t.out.Write(append(record, '\n')); err != nil {
		return fmt.Errorf("retain audit stream: %w", err)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, event := range events {
		// Attribution is exact string equality.
		if event.UserAgent == t.userAgent {
			t.events = append(t.events, Observation{FirstSeen: now, Event: event})
		}
	}
	return nil
}

// Events returns the observations so far; an exited reader or a bad line is an error.
func (t *AuditTail) Events() ([]Observation, error) {
	select {
	case <-t.done:
		return nil, errors.New("audit tail exited during sampling")
	default:
	}
	return t.snapshot()
}

func (t *AuditTail) snapshot() ([]Observation, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]Observation(nil), t.events...), t.err
}

// Final stops the reader and returns every decoded observation.
func (t *AuditTail) Final() ([]Observation, error) {
	if err := t.Stop(); err != nil {
		return nil, err
	}
	return t.snapshot()
}

// Stop ends the reader once.
func (t *AuditTail) Stop() error {
	t.stopped.Do(func() {
		t.cancel()
		<-t.done
		var exit *exec.ExitError
		if err := t.cmd.Wait(); err != nil && !errors.As(err, &exit) && !errors.Is(err, context.Canceled) {
			t.stopErr = fmt.Errorf("stop audit tail: %w", err)
		}
	})
	return t.stopErr
}
