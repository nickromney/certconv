package cert

import (
	"bufio"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"strings"
	"testing"
)

const (
	sshPayloadPadded   = "MDEyMzQ1Njc4OQ==" // "0123456789"
	sshPayloadUnpadded = "MDEyMzQ1Njc4OQ"
)

// The CLI classifies bytes and the TUI classifies a path. Both are checked
// against the same content; "-" marks a case one of them does not decide.
func TestDetection_ByContent(t *testing.T) {
	root := issue(t, "root", nil, issueOptions{ca: true})
	certPEM := string(root.certPEM())
	keyPEM := string(root.keyPEM(t))
	pkcs8 := "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
	publicPEM := "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"
	k1, _ := pem.Decode([]byte(secp256k1Cert))
	longLine := strings.Repeat("x", bufio.MaxScanTokenSize+10) + "\n"

	cases := []struct {
		label, name, content string
		fromPath             FileType // "" when the path detector returns an error
		fromBytes            FileType
	}{
		{"nothing", "empty.txt", "", FileTypeUnknown, FileTypeUnknown},
		{"only whitespace", "blank.txt", " \n\t\r\n", FileTypeUnknown, FileTypeUnknown},
		{"text that is not base64", "notes.txt", "this is not a certificate!\n", FileTypeUnknown, FileTypeUnknown},
		{"binary that is not DER", "blob.bin", "\x30\x82junk\x00\x01", FileTypeUnknown, FileTypeUnknown},
		{"certificate", "server.crt", certPEM, FileTypeCert, FileTypeCert},
		{"key", "server.pem", keyPEM, FileTypeKey, FileTypeKey},
		{"pkcs8 key", "server.pem", pkcs8, FileTypeKey, FileTypeKey},
		{"certificate then key", "both.pem", certPEM + keyPEM, FileTypeCombined, FileTypeCombined},
		{"key then certificate", "both.pem", keyPEM + certPEM, FileTypeCombined, FileTypeCombined},
		// Once both markers are seen the answer is known; nothing after them
		// can change it, not even a line too long to scan.
		{"combined, then an unscannable line", "both.pem", certPEM + keyPEM + longLine, FileTypeCombined, FileTypeCombined},
		{"unscannable line first", "both.pem", longLine + certPEM, "", FileTypeUnknown},
		{"PEM public key", "server.pem", publicPEM, FileTypePublicKey, FileTypePublicKey},
		{"RSA public key", "server.pem", "-----BEGIN RSA PUBLIC KEY-----\nAAAA\n-----END RSA PUBLIC KEY-----\n", FileTypePublicKey, FileTypePublicKey},
		{"OpenSSH public key without .pub", "id_ed25519.txt", "\n  ssh-ed25519 " + sshPayloadPadded + " me@host\n", FileTypePublicKey, FileTypePublicKey},
		{"a word and a number are not an OpenSSH key", "notes.txt", "total 1234\n", FileTypeUnknown, FileTypeUnknown},

		// The .key extension is trusted unless the content says otherwise.
		{".key with a key", "server.key", keyPEM, FileTypeKey, FileTypeKey},
		{".key with an OpenSSH private key", "id.key", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n", FileTypeKey, FileTypeKey},
		{".key holding certificate and key", "both.key", certPEM + keyPEM, FileTypeCombined, FileTypeCombined},
		{".key holding a public key", "pub.key", publicPEM, FileTypePublicKey, FileTypePublicKey},
		{".key that cannot be scanned", "odd.key", longLine, FileTypeKey, FileTypeKey},

		{".key holding only a certificate", "cert.key", certPEM, FileTypeKey, FileTypeCert},
		{".key holding a certificate and a public key", "cert.key", certPEM + publicPEM, FileTypePublicKey, FileTypeCert},
		{".key holding an OpenSSH public key", "id.key", "ssh-ed25519 " + sshPayloadPadded + "\n", FileTypeKey, FileTypePublicKey},
		{".key holding a public key, then an unscannable line", "odd.key", publicPEM + longLine, FileTypeKey, FileTypePublicKey},

		// openssl does not accept an indented header; the bytes detector does.
		{"indented key header", "server.pem", "  -----BEGIN PRIVATE KEY-----\n", FileTypeUnknown, FileTypeKey},
		{"certificate, then indented key header", "server.pem", certPEM + "  -----BEGIN PRIVATE KEY-----\n", FileTypeCert, FileTypeCombined},
		{"indented key header in a .key", "server.key", "  -----BEGIN PRIVATE KEY-----\n" + publicPEM, FileTypePublicKey, FileTypeKey},
		{"certificate, then an unscannable line", "server.pem", certPEM + longLine, "", FileTypeCert},

		// A certificate in DER is found by its content, whatever its name.
		{"DER named .bin", "cert.bin", string(root.cert.Raw), FileTypeDER, FileTypeDER},
		{"DER without an extension", "cert", string(root.cert.Raw), FileTypeDER, FileTypeDER},
		{"DER named .cer", "cert.cer", string(root.cert.Raw), FileTypeDER, FileTypeDER},
		{"DER named .crt", "cert.crt", string(root.cert.Raw), FileTypeDER, FileTypeDER},
		{"DER with a byte after it", "cert.cer", string(root.cert.Raw) + "\n", FileTypeUnknown, FileTypeUnknown},
		// Only openssl can read this one, and only a certificate's name says
		// that openssl should be asked.
		{"DER only openssl reads, .der", "k1.der", string(k1.Bytes), FileTypeDER, FileTypeUnknown},
		{"DER only openssl reads, .cer", "k1.cer", string(k1.Bytes), FileTypeDER, FileTypeUnknown},
		{"DER only openssl reads, .crt", "k1.crt", string(k1.Bytes), FileTypeDER, FileTypeUnknown},
		{"DER only openssl reads, .bin", "k1.bin", string(k1.Bytes), FileTypeUnknown, FileTypeUnknown},
		{"DER named .der", "cert.der", string(root.cert.Raw), FileTypeDER, FileTypeDER},
		{"a .der that is not DER", "cert.der", "this is not a certificate!", FileTypeDER, FileTypeUnknown},
		{"a .der that is PEM", "cert.der", certPEM, FileTypeCert, FileTypeCert},
		{"a .der that is a PEM key", "key.der", keyPEM, FileTypeKey, FileTypeKey},
		{"a .der that cannot be scanned", "odd.der", longLine, FileTypeDER, FileTypeBase64},

		// Only the bytes detector looks for base64.
		{"base64, padded", "blob.txt", "aGVsbG8gd29ybGQ=\n", FileTypeUnknown, FileTypeBase64},
		{"base64, unpadded", "blob.txt", "aGVsbG8gd29ybGQ", FileTypeUnknown, FileTypeBase64},
		{"base64, wrapped and indented", "blob.txt", "  aGVsbG8g\r\n\td29ybGQ=\r\n", FileTypeUnknown, FileTypeBase64},
		{"base64 of a certificate", "blob.txt", base64.StdEncoding.EncodeToString(root.cert.Raw), FileTypeUnknown, FileTypeBase64},
	}

	dir := t.TempDir()
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			if got := DetectTypeFromNameAndBytes(tc.name, []byte(tc.content)); got != tc.fromBytes {
				t.Errorf("from bytes: got %q, want %q", got, tc.fromBytes)
			}
			got, err := DetectType(write(t, dir, tc.name, []byte(tc.content)))
			if tc.fromPath == "" {
				if err == nil {
					t.Errorf("from path: got %q, want an error", got)
				}
				return
			}
			if err != nil || got != tc.fromPath {
				t.Errorf("from path: got %q (%v), want %q", got, err, tc.fromPath)
			}
		})
	}
}

func TestDetection_ExtensionDecidesWithoutReadingTheFile(t *testing.T) {
	for name, want := range map[string]FileType{
		"a.pfx": FileTypePFX, "a.P12": FileTypePFX, "a.pub": FileTypePublicKey,
		"a.b64": FileTypeBase64, "a.BASE64": FileTypeBase64, "a.p7b": FileTypeP7B, "a.p7c": FileTypeP7B,
	} {
		// The content is a certificate, which the extension overrides.
		content := issue(t, "x", nil, issueOptions{}).certPEM()
		if got := DetectTypeFromNameAndBytes(name, content); got != want {
			t.Errorf("%s from bytes: got %q, want %q", name, got, want)
		}
		if got, err := DetectType("/nonexistent/" + name); err != nil || got != want {
			t.Errorf("%s from path: got %q (%v), want %q", name, got, err, want)
		}
	}
	for _, name := range []string{"a.pem", "a.der", "a.cer", "a"} {
		if _, err := DetectType("/nonexistent/" + name); err == nil {
			t.Errorf("%s: a missing file with no telling extension must be an error", name)
		}
	}
}

func TestIsCertLikeName(t *testing.T) {
	for name, want := range map[string]bool{
		"a.pem": true, "a.crt": true, "a.cer": true, "a.key": true, "a.der": true,
		"a.pfx": true, "a.p12": true, "a.pub": true, "a.p7b": true, "a.p7c": true,
		"a.b64": true, "a.base64": true, "dir/A.PEM": true,
		"pem": false, "a.pem.bak": false, "a.txt": false, "a.": false, "": false,
	} {
		if got := IsCertLikeName(name); got != want {
			t.Errorf("%q: got %v, want %v", name, got, want)
		}
	}
}

func TestReadFirstNonEmptyLine(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		label, content, want string
		wantErr              error // nil with want == "" means "some error"
	}{
		{"skips blank lines and trims", "\n \t\n  first line  \nsecond\n", "first line", nil},
		{"no final newline", "only", "only", nil},
		{"empty", "", "", nil},
		{"whitespace only", " \n\t\n", "", nil},
		{"line too long to scan", strings.Repeat("x", bufio.MaxScanTokenSize+10), "", bufio.ErrTooLong},
	} {
		t.Run(tc.label, func(t *testing.T) {
			fromBytes, bytesErr := ReadFirstNonEmptyLineBytes([]byte(tc.content))
			fromFile, fileErr := ReadFirstNonEmptyLine(write(t, dir, "in.txt", []byte(tc.content)))
			for source, got := range map[string]struct {
				line string
				err  error
			}{"bytes": {fromBytes, bytesErr}, "file": {fromFile, fileErr}} {
				if tc.want != "" {
					if got.err != nil || got.line != tc.want {
						t.Errorf("%s: got %q, %v; want %q", source, got.line, got.err, tc.want)
					}
					continue
				}
				if got.err == nil || got.line != "" {
					t.Errorf("%s: got %q, %v; want an error", source, got.line, got.err)
				}
				if tc.wantErr != nil && !errors.Is(got.err, tc.wantErr) {
					t.Errorf("%s: got error %v, want %v", source, got.err, tc.wantErr)
				}
			}
		})
	}
	if _, err := ReadFirstNonEmptyLine(dir + "/missing"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: got %v", err)
	}
}

func TestParseOpenSSHPublicKeyLine(t *testing.T) {
	for _, tc := range []struct {
		line string
		want *OpenSSHPublicKey // nil means rejected
	}{
		{"ssh-ed25519 " + sshPayloadPadded, &OpenSSHPublicKey{Algorithm: "ssh-ed25519", Base64: sshPayloadPadded}},
		{"ssh-rsa " + sshPayloadUnpadded, &OpenSSHPublicKey{Algorithm: "ssh-rsa", Base64: sshPayloadUnpadded}},
		{"  ssh-ed25519   " + sshPayloadPadded + "   me@host  ", &OpenSSHPublicKey{Algorithm: "ssh-ed25519", Base64: sshPayloadPadded, Comment: "me@host"}},
		{"ssh-ed25519 " + sshPayloadPadded + " my  laptop key", &OpenSSHPublicKey{Algorithm: "ssh-ed25519", Base64: sshPayloadPadded, Comment: "my laptop key"}},
		{"ecdsa-sha2-nistp256 " + sshPayloadPadded, &OpenSSHPublicKey{Algorithm: "ecdsa-sha2-nistp256", Base64: sshPayloadPadded}},
		{"sk-ssh-ed25519@openssh.com " + sshPayloadPadded, &OpenSSHPublicKey{Algorithm: "sk-ssh-ed25519@openssh.com", Base64: sshPayloadPadded}},
		{"", nil},
		{"   ", nil},
		{"ssh-ed25519", nil},
		{"ssh-ed25519 not*base64", nil},
		{"rsa " + sshPayloadPadded, nil},
		{"total 1234", nil},
	} {
		got, err := ParseOpenSSHPublicKeyLine(tc.line)
		if tc.want == nil {
			if err == nil || got != nil {
				t.Errorf("%q: accepted as %+v", tc.line, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", tc.line, err)
			continue
		}
		want := *tc.want
		want.RawLine = strings.TrimSpace(tc.line)
		if *got != want {
			t.Errorf("%q: got %+v, want %+v", tc.line, *got, want)
		}
	}
}
