package main

import (
	"flag"
	"fmt"
	"io"
)

// parseNoFlags enforces the exact no-input shape of settle pin commands.
func parseNoFlags(command string, args []string) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("%s rejects positional argument %q", command, flags.Arg(0))
	}
	return nil
}
