package safetext

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestLineAndBlock(t *testing.T) {
	const bad = "\ufffd"
	for _, tc := range []struct{ name, in, line, block string }{
		{"empty", "", "", ""},
		{"plain", "CN=leaf, O=Acme", "CN=leaf, O=Acme", "CN=leaf, O=Acme"},
		{"other scripts, accents and emoji", "Zoë 証明書 עברית 🔐", "Zoë 証明書 עברית 🔐", "Zoë 証明書 עברית 🔐"},
		{"title sequence", "a\x1b]0;PWNED\x07b", "a" + bad + "]0;PWNED" + bad + "b", "a" + bad + "]0;PWNED" + bad + "b"},
		{"colour", "\x1b[31mred", bad + "[31mred", bad + "[31mred"},
		{"C1 control", "a\u009b2Jb", "a" + bad + "2Jb", "a" + bad + "2Jb"},
		{"bare C1 byte", "a\x9b2Jb", "a" + bad + "2Jb", "a" + bad + "2Jb"},
		{"truncated UTF-8", "a\xe8\xa8", "a" + bad + bad, "a" + bad + bad},
		{"NUL, backspace, delete", "\x00\b\x7f", bad + bad + bad, bad + bad + bad},
		{"text reordering", "a\u202egpj\u2066b\u200fc", "a" + bad + "gpj" + bad + "b" + bad + "c", "a" + bad + "gpj" + bad + "b" + bad + "c"},
		{"newline and tab", "a\n\tb", "a" + bad + bad + "b", "a\n\tb"},
		{"CRLF", "a\r\nb", "a" + bad + bad + "b", "a\nb"},
		{"lone CR", "secret\rfake", "secret" + bad + "fake", "secret" + bad + "fake"},
		{"CR CR LF", "a\r\r\nb", "a" + bad + bad + bad + "b", "a" + bad + "\nb"},
	} {
		if got := Line(tc.in); got != tc.line {
			t.Errorf("%s: Line(%q) = %q, want %q", tc.name, tc.in, got, tc.line)
		}
		if got := Block(tc.in); got != tc.block {
			t.Errorf("%s: Block(%q) = %q, want %q", tc.name, tc.in, got, tc.block)
		}
	}
}

func terminalActsOn(r rune) bool {
	return unicode.IsControl(r) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069)
}

func FuzzOutputIsSafe(f *testing.F) {
	for _, seed := range []string{"", "plain", "\x1b[2J", "\u009b", "\x9b", "a\r\nb", "\u202e", "\xff\xfe", "🔐\n"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		line, block := Line(s), Block(s)
		if strings.ContainsFunc(line, terminalActsOn) || !utf8.ValidString(line) {
			t.Errorf("Line(%q) = %q", s, line)
		}
		if strings.ContainsFunc(strings.NewReplacer("\n", "", "\t", "").Replace(block), terminalActsOn) || !utf8.ValidString(block) {
			t.Errorf("Block(%q) = %q", s, block)
		}
		if Line(line) != line || Block(block) != block {
			t.Errorf("a second pass changes the result for %q", s)
		}

		plain, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		safe := JSON(plain)
		if strings.ContainsFunc(string(safe), terminalActsOn) {
			t.Errorf("JSON of %q = %q", s, safe)
		}
		var want, got string
		if err := json.Unmarshal(plain, &want); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(safe, &got); err != nil || got != want {
			t.Errorf("JSON of %q reads back as %q, %v", s, got, err)
		}
	})
}
