package settle

import (
	"errors"
	_ "unsafe" // required by go:linkname
)

// runtime.nanotime is CLOCK_MONOTONIC on linux and mach_absolute_time on darwin: both are
// host-wide, so parent and child share it without cgo or a new module requirement.
//
//go:linkname nanotime runtime.nanotime
func nanotime() int64

// MonoNanos reads the host monotonic clock shared by parent and probe child.
func MonoNanos() (int64, error) {
	if now := nanotime(); now > 0 {
		return now, nil
	}
	return 0, errors.New("monotonic clock returned a non-positive reading")
}
