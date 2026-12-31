package main

import (
	"strings"
	"testing"
)

func TestSettlePinCommandsRejectPositional(t *testing.T) {
	for _, command := range []string{"select-settle-pin", "verify-settle-pin", "validate-settle-evidence"} {
		if err := parseNoFlags(command, nil); err != nil {
			t.Errorf("%s without arguments: %v", command, err)
		}
		for _, args := range [][]string{{"extra"}, {"--", "extra"}} {
			err := parseNoFlags(command, args)
			if err == nil || !strings.Contains(err.Error(), "positional") {
				t.Errorf("%s %v error = %v", command, args, err)
			}
		}
	}
}
