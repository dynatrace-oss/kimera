package settle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var errTest = errors.New("injected")

type fakeFile struct {
	bytes.Buffer
	log                         *[]string
	max                         int
	writeErr, syncErr, closeErr error
}

func (f *fakeFile) Write(b []byte) (int, error) {
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	if f.max > 0 && len(b) > f.max {
		n, _ := f.Buffer.Write(b[:f.max])
		return n, io.ErrShortWrite
	}
	return f.Buffer.Write(b)
}
func (f *fakeFile) Sync() error  { *f.log = append(*f.log, "fsync-file"); return f.syncErr }
func (f *fakeFile) Close() error { *f.log = append(*f.log, "close"); return f.closeErr }

func TestSettleJournalPersistenceControl(t *testing.T) {
	stream := start("w-a", 1, t0-9, "o") + result("w-a", 2, t0-8, "o") + start("w-a", 3, t0-1, "open")

	t.Run("exact bytes, short writes retried, fsync close dirsync in order", func(t *testing.T) {
		log := []string{}
		f := &fakeFile{log: &log, max: 7}
		got := persist(strings.NewReader(stream), f, func() error { log = append(log, "fsync-dir"); return nil })
		if !got.Durable() || f.String() != stream {
			t.Fatalf("%+v %q", got, f.String())
		}
		if !slices.Equal(log, []string{"fsync-file", "close", "fsync-dir"}) {
			t.Fatalf("order %v", log)
		}
		sum := sha256.Sum256([]byte(stream))
		if got.SHA256 != hex.EncodeToString(sum[:]) || got.PartialTailBytes != 0 {
			t.Fatalf("%+v", got)
		}
	})

	failures := map[string]struct {
		file *fakeFile
		src  io.Reader
		dir  error
	}{
		"write failure":     {file: &fakeFile{writeErr: errTest}},
		"file fsync":        {file: &fakeFile{syncErr: errTest}},
		"close":             {file: &fakeFile{closeErr: errTest}},
		"dir fsync":         {file: &fakeFile{}, dir: errTest},
		"parent read death": {file: &fakeFile{}, src: io.MultiReader(strings.NewReader(stream), &errReader{})},
		"partial line":      {file: &fakeFile{}, src: strings.NewReader(stream + "{\"par")},
	}
	for name, c := range failures {
		t.Run(name, func(t *testing.T) {
			c.file.log = &[]string{}
			src := c.src
			if src == nil {
				src = strings.NewReader(stream)
			}
			if got := persist(src, c.file, func() error { return c.dir }); got.Durable() {
				t.Fatalf("durable: %+v", got)
			}
		})
	}

	t.Run("missing fsync marker", func(t *testing.T) {
		if (PersistResult{}).Durable() {
			t.Fatal("zero result is durable")
		}
	})

	t.Run("real file keeps incomplete bracket and refuses reuse", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "operation-journal.jsonl")
		file, err := CreateJournalFile(path)
		if err != nil {
			t.Fatal(err)
		}
		got := file.Persist(strings.NewReader(stream))
		if !got.Durable() {
			t.Fatalf("%+v", got)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if j := parse(t, string(raw)); j.Incomplete() != 1 {
			t.Fatalf("incomplete=%d", j.Incomplete())
		}
		if _, err := CreateJournalFile(path); err == nil {
			t.Fatal("journal file reused")
		}
	})
}

type errReader struct{}

func (*errReader) Read([]byte) (int, error) { return 0, errTest }
