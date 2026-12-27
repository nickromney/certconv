// Package safetext makes untrusted text safe to print on a terminal.
//
// File contents, file names, certificate fields and openssl's messages about
// them are all chosen by whoever made the file. A terminal acts on the control
// characters in them: it can be retitled, recoloured, cleared, or on some
// terminals made to do more. Use this on such text as it is printed, before any
// styling. Text that is copied, saved or piped as data keeps its exact bytes.
package safetext

import (
	"bytes"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Line makes s safe as part of one line. Every control character becomes
// U+FFFD, newlines and tabs included, so a file name cannot start a new line
// that looks like the program's own output.
func Line(s string) string {
	return strings.Map(func(r rune) rune {
		if hazard(r) || r == '\n' || r == '\t' {
			return utf8.RuneError
		}
		return r
	}, s)
}

// Block is Line for text that has lines of its own: newlines and tabs stay,
// and a CRLF line ending becomes a newline.
func Block(s string) string {
	return strings.Map(func(r rune) rune {
		if hazard(r) {
			return utf8.RuneError
		}
		return r
	}, strings.ReplaceAll(s, "\r\n", "\n"))
}

// JSON escapes the unsafe characters in an encoded JSON document. Unlike the
// others it loses nothing: a parser reads back the same strings. encoding/json
// already escapes those below U+0020 and replaces invalid UTF-8.
func JSON(doc []byte) []byte {
	if !bytes.ContainsFunc(doc, hazard) {
		return doc
	}
	var out bytes.Buffer
	for _, r := range string(doc) {
		if hazard(r) {
			fmt.Fprintf(&out, `\u%04x`, r)
			continue
		}
		out.WriteRune(r)
	}
	return out.Bytes()
}

// hazard reports whether r must not reach a terminal. Newline and tab are left
// to the caller. The C1 controls (U+0080 to U+009F) count: a terminal can read
// U+009B as it does ESC [. So do the characters that reorder text, which can
// make a name such as "cert<U+202E>gpj.pem" read as something else.
//
// strings.Map turns bytes that are not valid UTF-8, such as a bare 0x9b, into
// U+FFFD by itself.
func hazard(r rune) bool {
	if r == '\n' || r == '\t' {
		return false
	}
	return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r)
}
