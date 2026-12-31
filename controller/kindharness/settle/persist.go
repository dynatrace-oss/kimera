package settle

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// PersistResult records the parent-side durability of one journal.
type PersistResult struct {
	FsyncCompleted   bool   `json:"journalFsyncCompleted"`
	SHA256           string `json:"journalFileSHA256"`
	PartialTailBytes int    `json:"journalPartialTailBytes"`
	Error            string `json:"journalPersistError,omitempty"`
}

// Durable reports a protocol-valid persistence.
func (p PersistResult) Durable() bool {
	return p.FsyncCompleted && p.Error == "" && p.PartialTailBytes == 0
}

type journalFile interface {
	io.WriteCloser
	Sync() error
}

// JournalFile is the exclusively created per-trial journal.
type JournalFile struct{ file *os.File }

// CreateJournalFile creates the journal before the child starts and never reuses one.
func CreateJournalFile(path string) (*JournalFile, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create journal: %w", err)
	}
	return &JournalFile{file: file}, nil
}

// Persist appends the exact pipe bytes until EOF, then fsyncs file and directory.
func (f *JournalFile) Persist(src io.Reader) PersistResult {
	return persist(src, f.file, func() (err error) {
		dir, err := os.Open(filepath.Dir(f.file.Name()))
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, dir.Close()) }()
		return dir.Sync()
	})
}

func writeAll(dst io.Writer, data []byte) (int, error) {
	written := 0
	for written < len(data) {
		n, err := dst.Write(data[written:])
		written += n
		if err != nil && !errors.Is(err, io.ErrShortWrite) {
			return written, err
		}
		if n == 0 {
			return written, io.ErrShortWrite
		}
	}
	return written, nil
}

func persist(src io.Reader, file journalFile, syncDir func() error) PersistResult {
	var result PersistResult
	var errs []error
	hash := sha256.New()
	buffer := make([]byte, 64<<10)
	for {
		n, readErr := src.Read(buffer)
		if n > 0 {
			written, err := writeAll(file, buffer[:n])
			hash.Write(buffer[:written])
			for _, b := range buffer[:written] {
				if result.PartialTailBytes++; b == '\n' {
					result.PartialTailBytes = 0
				}
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("append journal: %w", err))
				_, _ = io.Copy(io.Discard, src) // the child must not block on a full pipe
				break
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			errs = append(errs, fmt.Errorf("read journal pipe: %w", readErr))
			break
		}
	}
	syncErr := file.Sync()
	closeErr := file.Close()
	var dirErr error
	if syncErr == nil && closeErr == nil {
		dirErr = syncDir()
	}
	result.FsyncCompleted = syncErr == nil && closeErr == nil && dirErr == nil
	if err := errors.Join(append(errs, syncErr, closeErr, dirErr)...); err != nil {
		result.Error = err.Error()
	}
	result.SHA256 = hex.EncodeToString(hash.Sum(nil))
	return result
}
