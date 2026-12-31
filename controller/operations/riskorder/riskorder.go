// Package riskorder implements the frozen operation-risk total order.
package riskorder

import "fmt"

var tokens = []string{"read_only", "ephemeral_workload", "mutate_owned", "mutate_preexisting", "destructive"}

// Tokens returns the frozen ordering from least to greatest risk.
func Tokens() []string {
	return append([]string(nil), tokens...)
}

// Rank returns the zero-based risk rank.
func Rank(token string) (int, error) {
	for index, candidate := range tokens {
		if candidate == token {
			return index, nil
		}
	}
	return 0, fmt.Errorf("unknown operation risk token %q", token)
}

// Compare orders two risk tokens. It returns -1, 0 or 1.
func Compare(left, right string) (int, error) {
	leftRank, err := Rank(left)
	if err != nil {
		return 0, fmt.Errorf("compare risk: %w", err)
	}
	rightRank, err := Rank(right)
	if err != nil {
		return 0, fmt.Errorf("compare risk: %w", err)
	}
	switch {
	case leftRank < rightRank:
		return -1, nil
	case leftRank > rightRank:
		return 1, nil
	default:
		return 0, nil
	}
}

// AtMost reports whether token is less than or equal to ceiling. Unknown tokens are false.
func AtMost(token, ceiling string) bool {
	comparison, err := Compare(token, ceiling)
	return err == nil && comparison <= 0
}
