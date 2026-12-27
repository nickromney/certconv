package cert

import (
	"errors"
	"slices"
	"strings"
)

// preferStderr returns stderr as the error when available. This avoids surfacing
// unhelpful "exit status N" messages to end users.
func preferStderr(err error, stderr []byte) error {
	msg := strings.TrimSpace(string(stderr))
	if msg != "" {
		return errors.New(msg)
	}
	return err
}

// containsAny reports whether s contains at least one of phrases.
func containsAny(s string, phrases ...string) bool {
	return slices.ContainsFunc(phrases, func(phrase string) bool {
		return strings.Contains(s, phrase)
	})
}
