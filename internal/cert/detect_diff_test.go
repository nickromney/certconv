package cert

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nickromney/certconv/test/testutil"
)

// detectExts are the filename shapes both detectors special-case, plus an
// extensionless name and a neutral extension. ".der" is left out on purpose:
// DetectType trusts that extension without reading the file, while the bytes
// detector only reports DER for content that parses.
var detectExts = []string{"", ".pem", ".crt", ".key", ".pub", ".pfx", ".p12", ".b64", ".base64", ".p7b", ".p7c", ".txt"}

// FuzzDetectTypeAgreement is a differential test: `certconv show` classifies
// in-memory bytes (DetectTypeFromNameAndBytes) while the TUI and the engine
// classify a path (DetectType). Whenever the path detector commits to a type,
// the bytes detector must report the same one, or the CLI and the TUI describe
// the same file differently.
//
// One difference is deliberate: DetectType calls a ".key" file a key unless it
// also holds a certificate, while the bytes detector still names a lone
// certificate or public key it finds inside one.
func FuzzDetectTypeAgreement(f *testing.F) {
	pair := testutil.MakeCertPair(f)
	for _, p := range []string{pair.CertPath, pair.KeyPath} {
		data, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Add([]byte(""))
	f.Add([]byte("garbage"))
	f.Add([]byte("aGVsbG8gd29ybGQ=\n"))
	f.Add([]byte("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"))
	f.Add([]byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"))
	f.Add([]byte("  -----BEGIN PRIVATE KEY-----\n"))
	f.Add([]byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGtVtZpTk4kqXQ0vX1oE0u2mQyqgkq0yq0yq0yq0yq0y user@host\n"))

	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, ext := range detectExts {
			path := filepath.Join(dir, "input"+ext)
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			fromPath, err := DetectType(path)
			if err != nil {
				continue // unreadable as lines (e.g. over-long token); the path detector gives no answer
			}
			fromBytes := DetectTypeFromNameAndBytes(path, data)
			if fromPath == FileTypeUnknown {
				continue // the bytes detector may additionally sniff DER/base64 content
			}
			if ext == ".key" && fromPath == FileTypeKey && (fromBytes == FileTypeCert || fromBytes == FileTypePublicKey) {
				continue
			}
			if fromBytes != fromPath {
				t.Errorf("ext %q: DetectType=%q, DetectTypeFromNameAndBytes=%q for %q", ext, fromPath, fromBytes, data)
			}
		}
	})
}
