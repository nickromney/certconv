package cli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nickromney/certconv/internal/cert"
	"github.com/nickromney/certconv/test/testutil"
)

// runCLI runs the command against the real openssl.
func runCLI(t *testing.T, stdin string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	saveOutputOptions(t)
	oldIsTTY := isTerminalFn
	t.Cleanup(func() { isTerminalFn = oldIsTTY })
	isTerminalFn = func(*os.File) bool { return false }

	cmd := NewRootCmd(cert.NewDefaultEngine(), nil, BuildInfo{Version: "test"})
	var out, errOut bytes.Buffer
	cmd.SetIn(strings.NewReader(stdin))
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(args)
	err = cmd.Execute()
	return out.String(), errOut.String(), err
}

func exitCode(err error) int {
	var exit *ExitError
	if errors.As(err, &exit) {
		return exit.Code
	}
	if err != nil {
		return 1
	}
	return 0
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeFile(t *testing.T, path string, data []byte) string {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// DER has room for one certificate or key. What is left out is named on
// stderr, away from output that is data.
func TestToDER_SaysWhatItLeftOut(t *testing.T) {
	a, b := testutil.MakeCertPair(t), testutil.MakeCertPair(t)
	dir := t.TempDir()
	certs := writeFile(t, filepath.Join(dir, "two.pem"), append(readFile(t, a.CertPath), readFile(t, b.CertPath)...))
	keys := writeFile(t, filepath.Join(dir, "two.key"), append(readFile(t, a.KeyPath), readFile(t, b.KeyPath)...))

	for _, tc := range []struct {
		label string
		args  []string
		want  string
	}{
		{"certificates", []string{"to-der", certs, filepath.Join(dir, "1.der")}, "holds 2 certificates"},
		{"keys", []string{"to-der", "--key", keys, filepath.Join(dir, "2.der")}, "holds 2 private keys"},
		{"PFX keys", []string{"to-pfx", a.CertPath, keys, filepath.Join(dir, "3.pfx")}, "holds 2 private keys"},
		{"one certificate", []string{"to-der", a.CertPath, filepath.Join(dir, "4.der")}, ""},
		{"one key", []string{"to-der", "--key", a.KeyPath, filepath.Join(dir, "5.der")}, ""},
		{"certificates, -d", []string{certs, "-d"}, "holds 2 certificates"},
		{"keys, -d", []string{keys, "-d"}, "holds 2 private keys"},
		{"quiet", []string{"to-der", "--quiet", certs, filepath.Join(dir, "6.der")}, ""},
	} {
		stdout, stderr, err := runCLI(t, "", tc.args...)
		if err != nil {
			t.Errorf("%s: %v", tc.label, err)
		}
		if tc.want == "" && stderr != "" || !strings.Contains(stderr, tc.want) {
			t.Errorf("%s: stderr is %q, want %q", tc.label, stderr, tc.want)
		}
		if strings.Contains(stdout, "holds 2") {
			t.Errorf("%s: the notice is on stdout", tc.label)
		}
	}
}

func TestCombine_SaysWhichKeysItDidNotCopy(t *testing.T) {
	a, b := testutil.MakeCertPair(t), testutil.MakeCertPair(t)
	dir := t.TempDir()
	keys := writeFile(t, filepath.Join(dir, "two.key"), append(readFile(t, a.KeyPath), readFile(t, b.KeyPath)...))
	both := writeFile(t, filepath.Join(dir, "both.pem"), append(readFile(t, b.CertPath), readFile(t, b.KeyPath)...))
	vpn := writeFile(t, filepath.Join(dir, "vpn.pem"), append([]byte("-----BEGIN OpenVPN Static key V1-----\n0123456789abcdef0123456789abcdef\n-----END OpenVPN Static key V1-----\n"), readFile(t, a.CertPath)...))
	for i, tc := range []struct {
		args []string
		want string
	}{
		{[]string{a.CertPath, a.KeyPath}, ""},
		{[]string{a.CertPath, keys}, "holds 2 private keys"},
		{[]string{a.CertPath, a.KeyPath, "--ca", both}, "both.pem also holds a private key"},
		{[]string{both, both}, ""},
		{[]string{vpn, a.KeyPath}, "vpn.pem also holds other blocks (OpenVPN Static key V1), which were not copied"},
	} {
		dest := filepath.Join(dir, strconv.Itoa(i))
		_, stderr, err := runCLI(t, "", slices.Insert(slices.Concat([]string{"combine"}, tc.args), 3, dest)...)
		if err != nil || (stderr == "") != (tc.want == "") || !strings.Contains(stderr, tc.want) {
			t.Errorf("%v: stderr is %q, want %q; %v", tc.args, stderr, tc.want, err)
		}
	}
}

// Redirected to a file, the output of chain has to be PEM and nothing else.
func TestChain_WarnsOnStderr(t *testing.T) {
	a, b := testutil.MakeCertPair(t), testutil.MakeCertPair(t)
	path := writeFile(t, filepath.Join(t.TempDir(), "two.pem"), slices.Concat(readFile(t, a.CertPath), readFile(t, b.CertPath)))
	stdout, stderr, err := runCLI(t, "", "chain", path)
	if err != nil || stderr == "" {
		t.Fatalf("expected a warning on stderr for unrelated certificates, got %q, %v", stderr, err)
	}
	if strings.Contains(stdout, "WARN") || strings.Contains(stdout, strings.TrimSpace(stderr)) {
		t.Errorf("a warning is mixed into the PEM:\n%s", stdout)
	}
}

func TestLint_JSONExitCode(t *testing.T) {
	pair := testutil.MakeCertPair(t)
	_, _, plainErr := runCLI(t, "", "lint", pair.CertPath)
	stdout, _, err := runCLI(t, "", "lint", "--json", pair.CertPath)
	clean := strings.Contains(stdout, `"clean": true`)
	if exitCode(err) != exitCode(plainErr) || (exitCode(err) == 0) != clean {
		t.Errorf("exit code %d with --json and %d without, for %s", exitCode(err), exitCode(plainErr), stdout)
	}
	if clean {
		t.Error("the certificate needs an issue for this test to mean anything")
	}
}

func TestExpiry_NegativeDaysIsAUsageError(t *testing.T) {
	pair := testutil.MakeCertPair(t)
	if _, _, err := runCLI(t, "", "expiry", pair.CertPath, "--days", "-5"); exitCode(err) != 2 {
		t.Errorf("got %v", err)
	}
}

func TestExpiry_SaysNotValidYet(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(48 * time.Hour), NotAfter: time.Now().Add(9999 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := writeFile(t, filepath.Join(t.TempDir(), "later.der"), der)
	if _, _, err := runCLI(t, "", "expiry", path); exitCode(err) != 1 || !strings.Contains(err.Error(), "not yet valid") {
		t.Errorf("got %v", err)
	}
}

// An empty secret is most often an unset variable, and gives a PFX that anyone
// can open.
func TestToPFX_RefusesAnEmptyPassword(t *testing.T) {
	pair := testutil.MakeCertPair(t)
	dir := t.TempDir()
	empty := writeFile(t, filepath.Join(dir, "empty"), []byte("\n"))
	dest := filepath.Join(dir, "out.pfx")
	for _, flags := range [][]string{{"--password-stdin"}, {"--password-file", empty}, {"--password", ""}, {"-p", ""}} {
		_, _, err := runCLI(t, "\n", append([]string{"to-pfx", pair.CertPath, pair.KeyPath, dest}, flags...)...)
		if exitCode(err) != 2 {
			t.Errorf("%v: got %v", flags, err)
		}
		if _, err := os.Stat(dest); err == nil {
			t.Errorf("%v: wrote a PFX", flags)
		}
	}
	if _, _, err := runCLI(t, "", "to-pfx", pair.CertPath, pair.KeyPath, dest); err != nil {
		t.Errorf("without a password option: %v", err)
	}
}
