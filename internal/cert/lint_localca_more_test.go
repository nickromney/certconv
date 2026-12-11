package cert

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func lintCodes(c *x509.Certificate) []string {
	var codes []string
	for _, issue := range LintCertificate(c) {
		codes = append(codes, issue.Code)
	}
	return codes
}

// 398 days is the longest validity browsers accept for a leaf, so exactly 398
// days is still fine.
func TestLint_LongValidityStartsAfter398Days(t *testing.T) {
	notBefore := time.Now().Add(-time.Hour).Truncate(time.Second)
	lasting := func(d time.Duration) *x509.Certificate {
		return issue(t, "leaf", nil, issueOptions{tweak: func(c *x509.Certificate) {
			c.DNSNames = []string{"leaf"}
			c.NotBefore, c.NotAfter = notBefore, notBefore.Add(d)
		}}).cert
	}
	if got := lintCodes(lasting(398 * 24 * time.Hour)); len(got) != 0 {
		t.Errorf("398 days: got %v, want clean", got)
	}
	if got := lintCodes(lasting(398*24*time.Hour + time.Second)); !slices.Equal(got, []string{"long-validity"}) {
		t.Errorf("398 days and a second: got %v", got)
	}
}

func TestLint_CAWithServerAuthNeedsCertSign(t *testing.T) {
	ca := func(usage x509.KeyUsage, ekus ...x509.ExtKeyUsage) *x509.Certificate {
		return issue(t, "ca", nil, issueOptions{ca: true, tweak: func(c *x509.Certificate) {
			c.DNSNames = []string{"ca"}
			c.KeyUsage, c.ExtKeyUsage = usage, ekus
		}}).cert
	}
	// Server auth can be anywhere in the list.
	if got := lintCodes(ca(x509.KeyUsageDigitalSignature, x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageCodeSigning)); !slices.Equal(got, []string{"ca-as-leaf"}) {
		t.Errorf("server auth without cert sign: got %v", got)
	}
	if got := lintCodes(ca(x509.KeyUsageDigitalSignature, x509.ExtKeyUsageClientAuth)); len(got) != 0 {
		t.Errorf("no server auth: got %v", got)
	}
	if got := lintCodes(ca(x509.KeyUsageCertSign|x509.KeyUsageDigitalSignature, x509.ExtKeyUsageServerAuth)); len(got) != 0 {
		t.Errorf("with cert sign: got %v", got)
	}
}

// useMkcertRoots points the two places DiscoverLocalCAs looks for mkcert's
// root at the given answers for the length of the test.
func useMkcertRoots(t *testing.T, fromCommand func() (string, error), platformDefault string) {
	t.Helper()
	origCommand, origDefault := mkcertCARootFn, defaultMkcertCARootFn
	t.Cleanup(func() { mkcertCARootFn, defaultMkcertCARootFn = origCommand, origDefault })
	mkcertCARootFn = fromCommand
	defaultMkcertCARootFn = func() string { return platformDefault }
}

func caDir(t *testing.T, cn string) string {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, "rootCA.pem", issue(t, cn, nil, issueOptions{ca: true}).certPEM())
	return dir
}

func discovered(t *testing.T, extraDirs ...string) []string {
	t.Helper()
	res, err := DiscoverLocalCAs(extraDirs)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range res.Entries {
		out = append(out, e.Source+" "+e.Subject)
	}
	return out
}

func TestDiscoverLocalCAs_WhereItLooksForMkcert(t *testing.T) {
	fromCommand, platformDefault := caDir(t, "from command"), caDir(t, "platform default")
	notADir := write(t, t.TempDir(), "file", []byte("x"))
	missing := filepath.Join(t.TempDir(), "missing")
	says := func(path string, err error) func() (string, error) {
		return func() (string, error) { return path, err }
	}

	for _, tc := range []struct {
		label    string
		command  func() (string, error)
		fallback string
		want     []string
	}{
		{"mkcert answers", says(fromCommand, nil), platformDefault, []string{"mkcert CN=from command"}},
		{"mkcert is not installed", says("", errors.New("not found")), platformDefault, []string{"mkcert CN=platform default"}},
		// Whatever a failed command printed is not a path to trust.
		{"mkcert fails but prints a path", says(fromCommand, errors.New("exit status 1")), "", nil},
		{"mkcert names a missing directory", says(missing, nil), platformDefault, []string{"mkcert CN=platform default"}},
		{"mkcert names a file", says(notADir, nil), platformDefault, []string{"mkcert CN=platform default"}},
		{"mkcert answers nothing", says("", nil), platformDefault, []string{"mkcert CN=platform default"}},
		{"no default on this platform", says("", errors.New("not found")), "", nil},
		{"the default is missing", says("", errors.New("not found")), missing, nil},
		{"the default is a file", says("", errors.New("not found")), notADir, nil},
	} {
		t.Run(tc.label, func(t *testing.T) {
			useMkcertRoots(t, tc.command, tc.fallback)
			if got := discovered(t); !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDiscoverLocalCAs_ExtraDirectories(t *testing.T) {
	useMkcertRoots(t, func() (string, error) { return "", errors.New("not found") }, "")
	a, b := caDir(t, "a"), caDir(t, "b")
	notADir := write(t, t.TempDir(), "file", []byte("x"))

	// Blank, missing and non-directory entries are skipped; the rest are read in order.
	got := discovered(t, "", "   ", filepath.Join(a, "missing"), notADir, " "+a+" ", b)
	if want := []string{"custom CN=a", "custom CN=b"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}

	t.Run("a leading ~ is the home directory", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		if err := os.MkdirAll(filepath.Join(home, "cas"), 0o755); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(home, "cas"), "ca.pem", issue(t, "in home", nil, issueOptions{ca: true}).certPEM())
		write(t, home, "top.pem", issue(t, "home itself", nil, issueOptions{ca: true}).certPEM())

		if got := discovered(t, "~"+string(filepath.Separator)+"cas"); !slices.Equal(got, []string{"custom CN=in home"}) {
			t.Errorf("~/cas: got %v", got)
		}
		if got := discovered(t, "~"); !slices.Equal(got, []string{"custom CN=home itself"}) {
			t.Errorf("~: got %v", got)
		}
		// ~name is someone else's home, which is not expanded.
		if got := discovered(t, "~cas"); len(got) != 0 {
			t.Errorf("~cas: got %v", got)
		}
	})
}

func TestDiscoverLocalCAs_WhichFilesCount(t *testing.T) {
	useMkcertRoots(t, func() (string, error) { return "", errors.New("not found") }, "")
	dir := t.TempDir()
	ca := issue(t, "the ca", nil, issueOptions{ca: true})
	leaf := issue(t, "a leaf", ca, issueOptions{})
	second := issue(t, "second", nil, issueOptions{ca: true})

	// Names chosen so that every skipped file sorts before a file that counts.
	write(t, dir, "0-notes.txt", ca.certPEM())
	write(t, dir, "1-ca.crt", ca.certPEM())
	write(t, dir, "2-skip.key", leaf.keyPEM(t))
	write(t, dir, "3-ca.cer", ca.certPEM())
	write(t, dir, "4-ca.der", ca.cert.Raw)
	write(t, dir, "5-garbage.pem", []byte("not a certificate"))
	write(t, dir, "6-LEAF.PEM", leaf.certPEM())
	write(t, dir, "7-bundle.pem", slices.Concat(
		ca.certPEM(),
		leaf.keyPEM(t),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("corrupt")}),
		second.certPEM(),
	))
	if err := os.Mkdir(filepath.Join(dir, "8-nested.pem"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "8-nested.pem"), "inner.pem", ca.certPEM())

	res, err := DiscoverLocalCAs([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	day := func(c *issued) string { return c.cert.NotAfter.UTC().Format("2006-01-02") }
	entry := func(file string, c *issued, issuer string, isCA bool) LocalCAEntry {
		return LocalCAEntry{Source: "custom", File: filepath.Join(dir, file), Subject: "CN=" + c.name, Issuer: "CN=" + issuer, IsCA: isCA, Expiry: day(c)}
	}
	want := []LocalCAEntry{
		entry("1-ca.crt", ca, "the ca", true),
		entry("3-ca.cer", ca, "the ca", true),
		entry("4-ca.der", ca, "the ca", true),
		entry("6-LEAF.PEM", leaf, "the ca", false),
		entry("7-bundle.pem", ca, "the ca", true),
		entry("7-bundle.pem", second, "second", true),
	}
	if !slices.Equal(res.Entries, want) {
		t.Errorf("got:\n%+v\nwant:\n%+v", res.Entries, want)
	}
}
