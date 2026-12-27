package cert

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nickromney/certconv/test/testutil"
)

// detectExts are the filename shapes both detectors special-case, plus an
// extensionless name and a neutral extension.
var detectExts = []string{"", ".pem", ".crt", ".cer", ".der", ".key", ".pub", ".pfx", ".p12", ".b64", ".base64", ".p7b", ".p7c", ".txt"}

// FuzzDetectTypeAgreement compares the detector that chooses how to run a
// command (DetectType) with the one that describes a file
// (DetectTypeFromNameAndBytes). Whenever the first commits to a type, the
// second must report the same one, or certconv describes a file as one thing
// and handles it as another.
//
// Three differences are deliberate. DetectType calls a ".key" file a key unless
// it also holds a certificate, while the bytes detector still names a lone
// certificate or public key it finds inside one. DetectType calls DER it cannot
// parse a certificate if the name says so (.der, .cer, .crt), and any .der file
// that has no PEM in it, so that openssl is asked; the bytes detector does not
// guess. And where DetectType says
// unknown, the bytes detector may recognise an indented key header, DER or
// Base64.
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
				switch fromBytes {
				case FileTypeUnknown, FileTypeKey, FileTypeDER, FileTypeBase64:
				default:
					t.Errorf("ext %q: DetectType=%q, DetectTypeFromNameAndBytes=%q for %q", ext, fromPath, fromBytes, data)
				}
				continue
			}
			if ext == ".key" && fromPath == FileTypeKey && (fromBytes == FileTypeCert || fromBytes == FileTypePublicKey) {
				continue
			}
			byName := ext == ".der" || ext == ".cer" || ext == ".crt"
			if byName && fromPath == FileTypeDER && (fromBytes == FileTypeUnknown || fromBytes == FileTypeBase64 || fromBytes == FileTypeKey) {
				continue
			}
			if fromBytes != fromPath {
				t.Errorf("ext %q: DetectType=%q, DetectTypeFromNameAndBytes=%q for %q", ext, fromPath, fromBytes, data)
			}
		}
	})
}
