package cli

import (
	"bytes"
	"encoding/pem"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/nickromney/certconv/internal/cert"
	"github.com/nickromney/certconv/test/testutil"
)

// README.md: every command that inspects a certificate takes DER as readily as
// PEM, whatever the file is called. "show" used to, while "show-full" went by the
// name.
func TestCommandsReadACertificateInEitherEncodingUnderAnyName(t *testing.T) {
	pair := testutil.MakeCertPair(t)
	pemBytes, err := os.ReadFile(pair.CertPath)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pemBytes)
	dir := t.TempDir()

	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		root := NewRootCmd(cert.NewDefaultEngine(), nil, BuildInfo{})
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs(append(args, "--plain"))
		err := root.Execute()
		return out.String(), err
	}

	for name, data := range map[string][]byte{
		"c.pem": pemBytes, "p.der": pemBytes, "p.cer": pemBytes,
		"c.der": block.Bytes, "c.cer": block.Bytes, "c.crt": block.Bytes, "c.bin": block.Bytes,
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		for label, tc := range map[string]struct {
			args []string
			want string
		}{
			"show":      {[]string{"show", path}, "Subject: "},
			"show-full": {[]string{"show-full", path}, "Signature Algorithm"},
			"expiry":    {[]string{"expiry", path, "--days", "0"}, "Certificate valid"},
			"match":     {[]string{"match", path, pair.KeyPath}, "Private key matches"},
			"lint":      {[]string{"lint", path, "--json"}, `"file"`},
			"-d":        {[]string{path, "-d"}, string(block.Bytes)},
			"verify":    {[]string{"verify", path, pair.CertPath}, "verified"},
		} {
			out, err := run(tc.args...)
			if label == "lint" { // finding issues is an error, and this certificate has some
				_, _, issuesFound := ExitCode(err)
				if issuesFound {
					err = nil
				}
			}
			if err != nil || !strings.Contains(out, tc.want) {
				t.Errorf("%s %s: %v\n%s", label, name, err, out)
			}
		}
	}
}

// openssl's exit status alone tells nobody anything.
func TestAReadFailureSaysWhatOpenSSLSaid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "junk.der")
	if err := os.WriteFile(path, []byte("this is not a certificate!"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"show-full", path}, {"expiry", path}} {
		root := NewRootCmd(cert.NewDefaultEngine(), nil, BuildInfo{})
		root.SetOut(&bytes.Buffer{})
		root.SetErr(&bytes.Buffer{})
		root.SetArgs(args)
		err := root.Execute()
		// OpenSSL 3.5 says "find certificate", 4 "find or decode certificate", LibreSSL "load certificate".
		if err == nil || !regexp.MustCompile("(find|decode|load) certificate").MatchString(err.Error()) {
			t.Errorf("%s: got %v", args[0], err)
		}
	}
}
