package tui

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// displaySafe replaces every control character in untrusted text, except
// newlines and tabs, so that a viewed file cannot send escape sequences to the
// terminal. Bytes that are not valid UTF-8 are replaced too: some terminals
// act on a bare 0x9b as they do on ESC [. Use it on text about to be shown,
// before styling; copied text keeps the original.
func displaySafe(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && unicode.IsControl(r) {
			return utf8.RuneError
		}
		return r
	}, s)
}
