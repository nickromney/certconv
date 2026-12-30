package cert

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nickromney/certconv/test/testutil"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// scriptedExecutor answers each openssl call from a function and keeps the
// arguments it was given.
type scriptedExecutor struct {
	calls  [][]string
	files  [][]ExtraFile
	answer func(args []string) (stdout, stderr string, err error)
}

func (s *scriptedExecutor) Run(ctx context.Context, args ...string) ([]byte, []byte, error) {
	return s.RunWithExtraFiles(ctx, nil, args...)
}

func (s *scriptedExecutor) RunWithExtraFiles(_ context.Context, files []ExtraFile, args ...string) ([]byte, []byte, error) {
	s.calls = append(s.calls, slices.Clone(args))
	s.files = append(s.files, files)
	stdout, stderr, err := s.answer(args)
	return []byte(stdout), []byte(stderr), err
}

var errExit = errors.New("exit status 1")

// pki is a root, a leaf it issued with every kind of SAN, and the files
// openssl needs to work with them.
type pki struct {
	root, leaf                  *issued
	dir                         string
	rootPath, leafPath, keyPath string
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	root := issue(t, "root", nil, issueOptions{ca: true})
	leaf := issue(t, "leaf.example", root, issueOptions{tweak: func(c *x509.Certificate) {
		c.DNSNames = []string{"leaf.example", "www.leaf.example"}
		c.IPAddresses = []net.IP{net.ParseIP("192.0.2.7")}
		c.EmailAddresses = []string{"ops@leaf.example"}
		c.URIs = []*url.URL{{Scheme: "spiffe", Host: "leaf.example", Path: "/svc"}}
		c.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}})
	dir := t.TempDir()
	return &pki{
		root: root, leaf: leaf, dir: dir,
		rootPath: write(t, dir, "root.pem", root.certPEM()),
		leafPath: write(t, dir, "leaf.pem", leaf.certPEM()),
		keyPath:  write(t, dir, "leaf.key", leaf.keyPEM(t)),
	}
}

func fingerprintOf(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return strings.ReplaceAll(fmt.Sprintf("% X", sum[:]), " ", ":")
}

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// Whatever container a certificate arrives in, the summary describes that
// certificate.
func TestSummary_DescribesTheCertificateInEveryContainer(t *testing.T) {
	ctx := context.Background()
	eng := NewDefaultEngine()
	p := newPKI(t)

	der := write(t, p.dir, "leaf.der", p.leaf.cert.Raw)
	pfx := filepath.Join(p.dir, "leaf.pfx")
	if err := eng.ToPFX(ctx, p.leafPath, p.keyPath, pfx, "pw", "", ""); err != nil {
		t.Fatal(err)
	}
	p7b := makeP7B(t, t.TempDir(), p.leafPath, p.rootPath)
	combined := write(t, p.dir, "combined.pem", append(p.leaf.certPEM(), p.leaf.keyPEM(t)...))

	check := func(t *testing.T, s *CertSummary, want *x509.Certificate, wantType FileType) {
		t.Helper()
		if s.FileType != wantType {
			t.Errorf("FileType: got %q, want %q", s.FileType, wantType)
		}
		if !strings.Contains(s.Subject, want.Subject.CommonName) || !strings.Contains(s.Issuer, want.Issuer.CommonName) {
			t.Errorf("subject %q / issuer %q do not name %q / %q", s.Subject, s.Issuer, want.Subject.CommonName, want.Issuer.CommonName)
		}
		if s.Fingerprint != fingerprintOf(want) {
			t.Errorf("Fingerprint: got %q, want %q", s.Fingerprint, fingerprintOf(want))
		}
		if !strings.EqualFold(strings.TrimLeft(s.Serial, "0"), want.SerialNumber.Text(16)) {
			t.Errorf("Serial: got %q, want %x", s.Serial, want.SerialNumber)
		}
		if got := parseOpenSSLDate(s.NotAfter); !got.Equal(want.NotAfter) {
			t.Errorf("NotAfter: got %q, want %v", s.NotAfter, want.NotAfter)
		}
		if got := parseOpenSSLDate(s.NotBefore); !got.Equal(want.NotBefore) {
			t.Errorf("NotBefore: got %q, want %v", s.NotBefore, want.NotBefore)
		}
	}

	for name, path := range map[string]struct {
		path, password string
		fileType       FileType
	}{
		"PEM":      {p.leafPath, "", FileTypeCert},
		"combined": {combined, "", FileTypeCombined},
		"DER":      {der, "", FileTypeDER},
		"PFX":      {pfx, "pw", FileTypePFX},
		"P7B":      {p7b, "", FileTypeP7B},
	} {
		t.Run(name, func(t *testing.T) {
			s, err := eng.Summary(ctx, path.path, path.password)
			if err != nil {
				t.Fatal(err)
			}
			check(t, s, p.leaf.cert, path.fileType)
			if s.File != path.path {
				t.Errorf("File: got %q", s.File)
			}
			want := CertSummary{
				SANs:               []string{"leaf.example", "www.leaf.example", "192.0.2.7", "ops@leaf.example", "spiffe://leaf.example/svc"},
				SignatureAlgorithm: "ECDSA-SHA256",
				PublicKeyInfo:      "ECDSA P-256",
				KeyUsage:           []string{"Digital Signature", "Key Encipherment"},
				ExtKeyUsage:        []string{"Server Auth", "Client Auth"},
			}
			if !slices.Equal(s.SANs, want.SANs) || s.SignatureAlgorithm != want.SignatureAlgorithm ||
				s.PublicKeyInfo != want.PublicKeyInfo || !slices.Equal(s.KeyUsage, want.KeyUsage) ||
				!slices.Equal(s.ExtKeyUsage, want.ExtKeyUsage) || s.IsCA || s.IsSelfSigned {
				t.Errorf("got %+v", *s)
			}
		})
	}

	t.Run("a self-signed CA", func(t *testing.T) {
		s, err := eng.Summary(ctx, p.rootPath, "")
		if err != nil {
			t.Fatal(err)
		}
		check(t, s, p.root.cert, FileTypeCert)
		if !s.IsCA || !s.IsSelfSigned || !slices.Equal(s.KeyUsage, []string{"Certificate Sign"}) || len(s.SANs) != 0 || len(s.ExtKeyUsage) != 0 {
			t.Errorf("got %+v", *s)
		}
	})

	t.Run("in process, in the words certconv show prints", func(t *testing.T) {
		for name, data := range map[string][]byte{"leaf.pem": p.leaf.certPEM(), "leaf.der": p.leaf.cert.Raw} {
			s, err := summaryInProcess(name, data, "")
			if err != nil {
				t.Fatal(err)
			}
			if s.Fingerprint != fingerprintOf(p.leaf.cert) || s.Subject != "CN=leaf.example" || s.Issuer != "CN=root" ||
				s.NotAfter != p.leaf.cert.NotAfter.UTC().Format("Jan _2 15:04:05 2006 GMT") ||
				s.NotBefore != p.leaf.cert.NotBefore.UTC().Format("Jan _2 15:04:05 2006 GMT") ||
				s.Serial != strings.ToUpper(p.leaf.cert.SerialNumber.Text(16)) || s.File != name {
				t.Errorf("%s: got %+v", name, *s)
			}
		}
	})

	t.Run("a wrong PFX password is reported as such", func(t *testing.T) {
		if _, err := eng.Summary(ctx, pfx, "wrong"); !IsPFXIncorrectPassword(err) {
			t.Errorf("got %v", err)
		}
		if _, err := eng.Details(ctx, pfx, "wrong"); !IsPFXIncorrectPassword(err) {
			t.Errorf("details: got %v", err)
		}
		if _, err := eng.PFXCertsPEM(ctx, pfx, "wrong"); !IsPFXIncorrectPassword(err) {
			t.Errorf("certs: got %v", err)
		}
	})
}

func TestSummary_KeysAndPublicKeys(t *testing.T) {
	ctx := context.Background()
	eng := NewDefaultEngine()
	dir := t.TempDir()
	for _, tc := range []struct {
		name, content string
		want          CertSummary
	}{
		{"rsa.pem", "-----BEGIN RSA PRIVATE KEY-----\nMAA=\n-----END RSA PRIVATE KEY-----\n", CertSummary{FileType: FileTypeKey, KeyType: KeyTypeRSA}},
		{"ec.pem", "-----BEGIN EC PRIVATE KEY-----\nMAA=\n-----END EC PRIVATE KEY-----\n", CertSummary{FileType: FileTypeKey, KeyType: KeyTypeEC}},
		{"p8.pem", "-----BEGIN PRIVATE KEY-----\nMAA=\n-----END PRIVATE KEY-----\n", CertSummary{FileType: FileTypeKey, KeyType: KeyTypePKCS8}},
		{"id.pub", "ssh-ed25519 " + sshPayloadPadded + " me@host\n", CertSummary{FileType: FileTypePublicKey, PublicKeyAlgorithm: "ssh-ed25519", PublicKeyComment: "me@host"}},
		{"pub.pem", "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", CertSummary{FileType: FileTypePublicKey}},
		{"odd.pub", "neither kind of public key\n", CertSummary{FileType: FileTypePublicKey}},
		{"empty.pub", "", CertSummary{FileType: FileTypePublicKey}},
		{"notes.txt", "hello\n", CertSummary{FileType: FileTypeUnknown}},
	} {
		path := write(t, dir, tc.name, []byte(tc.content))
		got, err := eng.Summary(ctx, path, "")
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		want := tc.want
		want.File = path
		if got.FileType != want.FileType || got.KeyType != want.KeyType || got.File != want.File ||
			got.PublicKeyAlgorithm != want.PublicKeyAlgorithm || got.PublicKeyComment != want.PublicKeyComment {
			t.Errorf("%s: got %+v, want %+v", tc.name, *got, want)
		}
	}
}

func TestDetails_OpenSSHPublicKey(t *testing.T) {
	dir := t.TempDir()
	eng := NewDefaultEngine()
	// SHA-256 of "0123456789", unpadded base64, as ssh-keygen -l prints it.
	const fingerprint = "SHA256:hNiYd/DUBB77a/kaFvAkjy/Vc+avBcGflr7bn4gveII"
	sum := sha256.Sum256([]byte("0123456789"))
	if want := "SHA256:" + strings.TrimRight(encodeBase64(sum[:]), "="); want != fingerprint {
		t.Fatalf("fixture is wrong: %s", want)
	}

	got, err := eng.Details(context.Background(), write(t, dir, "id.pub", []byte("ssh-ed25519 "+sshPayloadUnpadded+" me@host\n")), "")
	if err != nil {
		t.Fatal(err)
	}
	want := "Public key (OpenSSH)\n\nAlgorithm: ssh-ed25519\nComment: me@host\nSize: 10 bytes\nFingerprint: " + fingerprint +
		"\n\nLine:\nssh-ed25519 " + sshPayloadUnpadded + " me@host\n"
	if got.RawText != want || got.FileType != FileTypePublicKey {
		t.Errorf("got %q\nwant %q", got.RawText, want)
	}

	got, err = eng.Details(context.Background(), write(t, dir, "bare.pub", []byte("ssh-ed25519 "+sshPayloadPadded+"\n")), "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got.RawText, "Comment") || !strings.Contains(got.RawText, "Fingerprint: "+fingerprint+"\n") {
		t.Errorf("got %q", got.RawText)
	}

	if _, err := eng.Details(context.Background(), write(t, dir, "odd.pub", []byte("neither\n")), ""); err == nil ||
		!strings.Contains(err.Error(), "unrecognised public key format") {
		t.Errorf("got %v", err)
	}
}

func TestDetails_ShowsTheCertificateText(t *testing.T) {
	ctx := context.Background()
	eng := NewDefaultEngine()
	p := newPKI(t)
	pfx := filepath.Join(p.dir, "leaf.pfx")
	if err := eng.ToPFX(ctx, p.leafPath, p.keyPath, pfx, "", p.rootPath, ""); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"PEM": p.leafPath,
		"DER": write(t, p.dir, "leaf.der", p.leaf.cert.Raw),
		"PFX": pfx,
		"P7B": makeP7B(t, t.TempDir(), p.leafPath, p.rootPath),
	} {
		d, err := eng.Details(ctx, path, "")
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !strings.Contains(d.RawText, "DNS:www.leaf.example") || d.File != path {
			t.Errorf("%s: text does not describe the leaf:\n%s", name, d.RawText)
		}
	}

	d, err := eng.Details(ctx, pfx, "")
	if err != nil {
		t.Fatal(err)
	}
	var inPFX []string
	for rest := d.PFXCerts; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		inPFX = append(inPFX, c.Subject.CommonName)
	}
	slices.Sort(inPFX)
	if !slices.Equal(inPFX, []string{"leaf.example", "root"}) {
		t.Errorf("PFX certificates: got %v", inPFX)
	}
}

func TestLasts_AtTheEdges(t *testing.T) {
	end := time.Date(2030, 1, 31, 12, 0, 0, 0, time.UTC)
	const day = 24 * time.Hour
	for _, tc := range []struct {
		before time.Duration // how long before the end it is
		days   int
		want   bool
	}{
		{0, 0, true}, {-time.Second, 0, false}, {-time.Millisecond, 0, true}, {-day, 0, false},
		{0, 1, false}, {day, 1, true}, {day - time.Second, 1, false}, {30 * day, 30, true}, {30*day - time.Second, 30, false}, {30 * day, 31, false},
	} {
		now := end.Add(-tc.before).In(time.FixedZone("far away", 14*60*60))
		if got := lasts(end, now, tc.days); got != tc.want {
			t.Errorf("%v before the end, %d days: got %v", tc.before, tc.days, got)
		}
	}
}

func TestExpiry(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	pemPath := write(t, dir, "c.pem", []byte("-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n"))
	derPath := write(t, dir, "c.der", []byte{0x30})

	const layout = "Jan _2 15:04:05 2006 GMT"
	in10Days := time.Now().UTC().Add(10*24*time.Hour + time.Hour).Truncate(time.Second)
	twoDaysAgo := time.Now().UTC().Add(-2*24*time.Hour - time.Hour).Truncate(time.Second)

	startdate := "notBefore=Jan  1 00:00:00 2020 GMT\n"
	for _, tc := range []struct {
		label, enddate string
		wantDate       string
		wantAt         time.Time
		wantDays       int
		wantValid      bool
	}{
		{"single-digit day", "notAfter=Feb  5 15:53:38 2099 GMT\n", "Feb  5 15:53:38 2099 GMT", time.Date(2099, 2, 5, 15, 53, 38, 0, time.UTC), -1, true},
		{"double-digit day", "notAfter=Feb 15 15:53:38 2099 GMT\n", "Feb 15 15:53:38 2099 GMT", time.Date(2099, 2, 15, 15, 53, 38, 0, time.UTC), -1, true},
		{"ten days and an hour away", "notAfter=" + in10Days.Format(layout), in10Days.Format(layout), in10Days, 10, false},
		{"expired two days ago", "notAfter=" + twoDaysAgo.Format(layout), twoDaysAgo.Format(layout), twoDaysAgo, -2, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			exec := &scriptedExecutor{answer: func([]string) (string, string, error) { return startdate + tc.enddate, "", nil }}
			got, err := NewEngine(exec).Expiry(ctx, pemPath, 30)
			if err != nil {
				t.Fatal(err)
			}
			if got.ExpiryDate != tc.wantDate || !got.ExpiresAt.Equal(tc.wantAt) || got.Valid != tc.wantValid {
				t.Errorf("got %+v", *got)
			}
			if got.ExpiresAt.Location() != time.UTC {
				t.Errorf("ExpiresAt is in %v, want UTC", got.ExpiresAt.Location())
			}
			if tc.wantDays != -1 && got.DaysLeft != tc.wantDays {
				t.Errorf("DaysLeft: got %d, want %d", got.DaysLeft, tc.wantDays)
			}
		})
	}

	// Without both dates there is no answer.
	for _, dates := range []string{startdate + "notAfter=soon\n", startdate, "notAfter=Feb  5 15:53:38 2099 GMT\n", ""} {
		exec := &scriptedExecutor{answer: func([]string) (string, string, error) { return dates, "", nil }}
		if got, err := NewEngine(exec).Expiry(ctx, pemPath, 0); err == nil {
			t.Errorf("dates %q: got %+v", dates, got)
		}
	}

	// A window that ends beyond the last year openssl can count to.
	t.Run("very long windows", func(t *testing.T) {
		for _, days := range []int{2_000_000, 2_914_000, 3_000_000, 106_751_991_167_301, math.MaxInt} {
			for _, end := range []time.Time{twoDaysAgo, in10Days, time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)} {
				exec := &scriptedExecutor{answer: func([]string) (string, string, error) {
					return startdate + "notAfter=" + end.Format(layout) + "\n", "", nil
				}}
				want := days == 2_000_000 && end.Year() == 9999
				if got, err := NewEngine(exec).Expiry(ctx, pemPath, days); err != nil || got.Valid != want {
					t.Errorf("%d days, ends %v: got %+v, %v", days, end, got, err)
				}
			}
		}
	})

	t.Run("asks openssl once, about the chosen certificate", func(t *testing.T) {
		for path, in := range map[string][]string{pemPath: nil, derPath: {"-in", derPath, "-inform", "DER"}} {
			exec := &scriptedExecutor{answer: func([]string) (string, string, error) { return "", "", errExit }}
			if _, err := NewEngine(exec).Expiry(ctx, path, 45); !errors.Is(err, errExit) {
				t.Errorf("%s: got %v", path, err)
			}
			want := [][]string{slices.Concat([]string{"x509"}, in, []string{"-noout", "-startdate", "-enddate"})}
			if !slices.EqualFunc(exec.calls, want, slices.Equal[[]string]) {
				t.Errorf("%s: openssl was run as %v, want %v", path, exec.calls, want)
			}
		}
	})

	// The single run must say what the two separate questions say.
	t.Run("one run agrees with asking openssl twice", func(t *testing.T) {
		p := newPKI(t) // valid for 24 hours
		der := write(t, p.dir, "leaf.der", p.leaf.cert.Raw)
		real := &OSExecutor{}
		for _, path := range []string{p.leafPath, p.rootPath, der} {
			var inform []string
			if path == der {
				inform = []string{"-inform", "DER"}
			}
			// No 1-day window: the fixture expires 24 hours after it was made,
			// to the second, so that answer flips when the clock ticks between
			// the separate run and the single one.
			for _, days := range []int{0, 2, 7, 400, 100000} {
				dateOut, _, err := real.Run(ctx, slices.Concat([]string{"x509", "-in", path}, inform, []string{"-noout", "-enddate"})...)
				if err != nil {
					t.Fatal(err)
				}
				_, _, checkErr := real.Run(ctx, slices.Concat([]string{"x509", "-in", path}, inform, []string{"-checkend", strconv.Itoa(days * 86400), "-noout"})...)
				wantDate := strings.TrimPrefix(strings.TrimSpace(string(dateOut)), "notAfter=")

				got, err := NewEngine(real).Expiry(ctx, path, days)
				if err != nil {
					t.Fatal(err)
				}
				if got.ExpiryDate != wantDate || got.Valid != (checkErr == nil) {
					t.Errorf("%s, %d days: got %q valid=%v; asked separately: %q valid=%v", filepath.Base(path), days, got.ExpiryDate, got.Valid, wantDate, checkErr == nil)
				}
			}
		}
	})

	t.Run("an unreadable certificate is an error", func(t *testing.T) {
		exec := &scriptedExecutor{answer: func([]string) (string, string, error) { return "", "bad", errExit }}
		if _, err := NewEngine(exec).Expiry(ctx, pemPath, 30); err == nil {
			t.Error("got no error")
		}
		if _, err := NewEngine(exec).Expiry(ctx, filepath.Join(dir, "missing.pem"), 30); err == nil {
			t.Error("missing file: got no error")
		}
	})

	t.Run("against a real certificate", func(t *testing.T) {
		p := newPKI(t) // valid for 24 hours
		eng := NewDefaultEngine()
		today, err := eng.Expiry(ctx, p.leafPath, 0)
		if err != nil {
			t.Fatal(err)
		}
		week, err := eng.Expiry(ctx, write(t, p.dir, "leaf.der", p.leaf.cert.Raw), 7)
		if err != nil {
			t.Fatal(err)
		}
		if !today.Valid || week.Valid {
			t.Errorf("valid now: %v, valid in a week: %v; want true, false", today.Valid, week.Valid)
		}
		if !today.ExpiresAt.Equal(p.leaf.cert.NotAfter) || !week.ExpiresAt.Equal(p.leaf.cert.NotAfter) || today.DaysLeft != 0 {
			t.Errorf("got %+v and %+v, want expiry %v", *today, *week, p.leaf.cert.NotAfter)
		}
	})
}

func TestRSAModulus(t *testing.T) {
	ctx := context.Background()
	eng := NewDefaultEngine()
	pair := testutil.MakeCertPair(t)
	c, err := ParseCertFile(pair.CertPath)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(c.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	modulus := modulusHex(t, c)

	for name, path := range map[string]string{
		"certificate": pair.CertPath,
		"private key": pair.KeyPath,
		"DER":         write(t, pair.Dir, "c.der", c.Raw),
		"combined":    testutil.MakeCombinedPEM(t, pair.CertPath, pair.KeyPath),
		"public key":  write(t, pair.Dir, "pub.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
	} {
		got, err := eng.RSAModulus(ctx, path)
		if err != nil || got != modulus {
			t.Errorf("%s: got %q, %v; want the key's modulus", name, got, err)
		}
	}

	ec := newPKI(t)
	for name, path := range map[string]string{
		"EC certificate":     ec.leafPath,
		"EC key":             ec.keyPath,
		"OpenSSH public key": write(t, ec.dir, "id.pub", []byte("ssh-ed25519 "+sshPayloadPadded+"\n")),
	} {
		if _, err := eng.RSAModulus(ctx, path); !errors.Is(err, ErrNotRSA) {
			t.Errorf("%s: got %v, want ErrNotRSA", name, err)
		}
	}
	if _, err := eng.RSAModulus(ctx, write(t, ec.dir, "x.pfx", nil)); err == nil || !strings.Contains(err.Error(), "unsupported file type: pfx") {
		t.Errorf("pfx: got %v", err)
	}
	if _, err := eng.RSAModulus(ctx, filepath.Join(ec.dir, "missing.pem")); err == nil {
		t.Error("missing file: got no error")
	}
}

func TestRSAModulus_ReportsWhatOpenSSLSaid(t *testing.T) {
	ctx := context.Background()
	path := write(t, t.TempDir(), "c.pem", []byte("-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n"))
	run := func(stdout, stderr string, err error) (string, error) {
		exec := &scriptedExecutor{answer: func([]string) (string, string, error) { return stdout, stderr, err }}
		return NewEngine(exec).RSAModulus(ctx, path)
	}

	for _, stderr := range []string{
		"Can't use -modulus with non-RSA certificates", "Not RSA", "this is a NON-RSA key",
		"x509: Unknown option -modulus", "expecting: an RSA key",
		"Not an RSA key", // OpenSSL 3 and 4, for an EC or Ed25519 private key
		"8768508672:error:06FFF07F:digital envelope routines:CRYPTO_internal:expecting an rsa key:p_lib.c:351:", // LibreSSL
	} {
		if _, err := run("", stderr, errExit); !errors.Is(err, ErrNotRSA) {
			t.Errorf("%q: got %v, want ErrNotRSA", stderr, err)
		}
	}
	// "expecting:" alone, or "rsa" alone, is some other failure.
	for _, stderr := range []string{"expecting: a certificate", "unable to load rsassa-pss key"} {
		if _, err := run("", "  "+stderr+"\n", errExit); err == nil || errors.Is(err, ErrNotRSA) || err.Error() != stderr {
			t.Errorf("%q: got %v, want the message itself", stderr, err)
		}
	}
	if _, err := run("", "", errExit); !errors.Is(err, errExit) {
		t.Errorf("silent failure: got %v", err)
	}
	if _, err := run("", "non-rsa", context.Canceled); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: got %v", err)
	}
	// Success with nothing to show means there was no modulus to print.
	// For a non-RSA certificate openssl exits 0 and prints a sentence where the
	// modulus would be. That sentence is not a modulus.
	for _, stdout := range []string{
		"", "Modulus=\n", "something else\n",
		"Modulus=No modulus for this public key type\n", // OpenSSL 3 and 4
		"Modulus=Wrong Algorithm type\n",                // LibreSSL
	} {
		if _, err := run(stdout, "", nil); !errors.Is(err, ErrNotRSA) {
			t.Errorf("stdout %q: got %v, want ErrNotRSA", stdout, err)
		}
	}
	if got, err := run("warning\n  Modulus= ABCD12 \n", "", nil); err != nil || got != "ABCD12" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestP7B(t *testing.T) {
	ctx := context.Background()
	eng := NewDefaultEngine()
	p := newPKI(t)
	p7b := makeP7B(t, t.TempDir(), p.leafPath, p.rootPath)

	out := filepath.Join(t.TempDir(), "made", "for", "me")
	res, err := eng.FromP7B(ctx, p7b, out)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Join(out, "bundle-0.pem"), filepath.Join(out, "bundle-1.pem")}
	if !slices.Equal(res.CertFiles, want) || !slices.Equal(listDir(t, out), []string{"bundle-0.pem", "bundle-1.pem"}) {
		t.Fatalf("got %v", res.CertFiles)
	}
	for i, wantCert := range []*x509.Certificate{p.leaf.cert, p.root.cert} {
		data, err := os.ReadFile(res.CertFiles[i])
		if err != nil {
			t.Fatal(err)
		}
		block, rest := pem.Decode(data)
		if block == nil || len(rest) != 0 || !slices.Equal(block.Bytes, wantCert.Raw) {
			t.Errorf("file %d is not exactly certificate %q", i, wantCert.Subject.CommonName)
		}
	}

	t.Run("DER holds the same certificates as PEM", func(t *testing.T) {
		der := filepath.Join(t.TempDir(), "bundle.p7b")
		if out, err := exec.Command("openssl", "pkcs7", "-in", p7b, "-outform", "DER", "-out", der).CombinedOutput(); err != nil {
			t.Fatalf("openssl pkcs7: %v\n%s", err, out)
		}
		fromDER, err := eng.FromP7B(ctx, der, filepath.Join(t.TempDir(), "out"))
		if err != nil {
			t.Fatal(err)
		}
		if len(fromDER.CertFiles) != len(res.CertFiles) {
			t.Fatalf("got %v", fromDER.CertFiles)
		}
		for i := range res.CertFiles {
			got, _ := os.ReadFile(fromDER.CertFiles[i])
			want, _ := os.ReadFile(res.CertFiles[i])
			if string(got) != string(want) {
				t.Errorf("certificate %d differs from the PEM bundle's", i)
			}
		}
		if s, err := eng.Summary(ctx, der, ""); err != nil || !strings.Contains(s.Subject, "leaf.example") {
			t.Errorf("summary: got %+v, %v", s, err)
		}
		if d, err := eng.Details(ctx, der, ""); err != nil || !strings.Contains(d.RawText, "leaf.example") {
			t.Errorf("details: %v", err)
		}
	})

	t.Run("failures say what openssl said", func(t *testing.T) {
		notP7B := write(t, t.TempDir(), "x.p7b", []byte("not a p7b"))
		for name, call := range map[string]func() error{
			"summary": func() error { _, err := eng.Summary(ctx, notP7B, ""); return err },
			"details": func() error { _, err := eng.Details(ctx, notP7B, ""); return err },
			"extract": func() error { _, err := eng.FromP7B(ctx, notP7B, t.TempDir()); return err },
		} {
			err := call()
			if err == nil || !strings.HasPrefix(err.Error(), "read p7b: ") || strings.Contains(err.Error(), "exit status") {
				t.Errorf("%s: got %v", name, err)
			}
		}
		silent := &scriptedExecutor{answer: func([]string) (string, string, error) { return "", " \n", errExit }}
		if _, err := NewEngine(silent).P7BSummary(ctx, notP7B); !errors.Is(err, errExit) {
			t.Errorf("silent failure: got %v", err)
		}
	})

	t.Run("a P7B with no certificates extracts nothing", func(t *testing.T) {
		empty := &scriptedExecutor{answer: func([]string) (string, string, error) {
			return "-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n", "", nil
		}}
		dir := filepath.Join(t.TempDir(), "out")
		if _, err := NewEngine(empty).FromP7B(ctx, p7b, dir); err == nil || !strings.Contains(err.Error(), "no certificates") {
			t.Errorf("got %v", err)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Error("the output directory was created for nothing")
		}
	})
}

func TestPFX_RoundTrip(t *testing.T) {
	ctx := context.Background()
	eng := NewDefaultEngine()
	p := newPKI(t)

	for _, withCA := range []bool{true, false} {
		caPath, wantFiles := "", []string{"site.crt", "site.key"}
		wantInPFX := []string{"leaf.example"}
		if withCA {
			caPath, wantFiles = p.rootPath, []string{"site-ca.crt", "site.crt", "site.key"}
			wantInPFX = []string{"leaf.example", "root"}
		}
		pfx := filepath.Join(t.TempDir(), "site.pfx")
		if err := eng.ToPFX(ctx, p.leafPath, p.keyPath, pfx, "pw", caPath, ""); err != nil {
			t.Fatal(err)
		}

		// The preview must build the same bundle as the real conversion.
		preview, err := eng.PFXBytes(ctx, p.leafPath, p.keyPath, "pw", caPath)
		if err != nil {
			t.Fatal(err)
		}
		onDisk, err := os.ReadFile(pfx)
		if err != nil {
			t.Fatal(err)
		}
		for source, data := range map[string][]byte{"file": onDisk, "preview": preview} {
			first, all, err := ParsePFXCertificates(data, "pw")
			if err != nil {
				t.Fatalf("%s: %v", source, err)
			}
			var got []string
			for _, c := range all {
				got = append(got, c.Subject.CommonName)
			}
			slices.Sort(got)
			if !first.Equal(p.leaf.cert) || !slices.Equal(got, wantInPFX) {
				t.Errorf("%s, CA %v: holds %v, want %v", source, withCA, got, wantInPFX)
			}
			if _, _, err := ParsePFXCertificates(data, "wrong"); !IsPFXIncorrectPassword(err) {
				t.Errorf("%s: wrong password gave %v", source, err)
			}
		}

		out := filepath.Join(t.TempDir(), "extracted")
		res, err := eng.FromPFX(ctx, pfx, out, "pw")
		if err != nil {
			t.Fatal(err)
		}
		if got := listDir(t, out); !slices.Equal(got, wantFiles) {
			t.Errorf("CA %v: extracted %v, want %v", withCA, got, wantFiles)
		}
		wantRes := FromPFXResult{CertFile: filepath.Join(out, "site.crt"), KeyFile: filepath.Join(out, "site.key")}
		if withCA {
			wantRes.CAFile = filepath.Join(out, "site-ca.crt")
		}
		if *res != wantRes {
			t.Errorf("got %+v, want %+v", *res, wantRes)
		}
		if c, err := ParseCertFile(res.CertFile); err != nil || !c.Equal(p.leaf.cert) {
			t.Errorf("extracted certificate is not the leaf: %v", err)
		}
		if m, err := eng.MatchKeyToCert(ctx, p.leafPath, res.KeyFile, ""); err != nil || !m.Match {
			t.Errorf("extracted key does not match the leaf: %v", err)
		}
		if withCA {
			if c, err := ParseCertFile(res.CAFile); err != nil || !c.Equal(p.root.cert) {
				t.Errorf("extracted CA is not the root: %v", err)
			}
		}

		// A wrong password must leave nothing behind, not even the directory.
		untouched := filepath.Join(t.TempDir(), "never")
		if _, err := eng.FromPFX(ctx, pfx, untouched, "wrong"); err == nil || !strings.Contains(err.Error(), "incorrect password") {
			t.Errorf("wrong password: got %v", err)
		}
		if _, err := os.Stat(untouched); !os.IsNotExist(err) {
			t.Error("a failed extraction created its output directory")
		}
	}

	other := newPKI(t)
	if _, err := eng.PFXBytes(ctx, p.leafPath, other.keyPath, "", ""); err == nil || !strings.Contains(err.Error(), "does NOT match") {
		t.Errorf("preview with another key: got %v", err)
	}
}

func TestConversions_PreserveTheirInput(t *testing.T) {
	ctx := context.Background()
	eng := NewDefaultEngine()
	p := newPKI(t)
	out := t.TempDir()
	at := func(name string) string { return filepath.Join(out, name) }

	steps := []error{
		eng.ToDER(ctx, p.leafPath, at("leaf.der"), false, ""),
		eng.FromDER(ctx, at("leaf.der"), at("leaf.pem"), false, ""),
		eng.ToDER(ctx, p.keyPath, at("key.der"), true, ""),
		eng.FromDER(ctx, at("key.der"), at("key.pem"), true, ""),
		eng.ToBase64(ctx, at("leaf.der"), at("leaf.b64")),
		eng.FromBase64(ctx, at("leaf.b64"), at("leaf-decoded.der")),
	}
	for i, err := range steps {
		if err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
	}

	der, _ := os.ReadFile(at("leaf.der"))
	if !slices.Equal(der, p.leaf.cert.Raw) {
		t.Error("ToDER did not produce the certificate's DER")
	}
	back, _ := os.ReadFile(at("leaf.pem"))
	if block, rest := pem.Decode(back); block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 || !slices.Equal(block.Bytes, p.leaf.cert.Raw) {
		t.Error("FromDER did not produce the certificate as one PEM block")
	}
	if m, err := eng.MatchKeyToCert(ctx, p.leafPath, at("key.pem"), ""); err != nil || !m.Match {
		t.Errorf("the key did not survive DER and back: %v", err)
	}
	b64, _ := os.ReadFile(at("leaf.b64"))
	if string(b64) != encodeBase64(p.leaf.cert.Raw) {
		t.Error("ToBase64 is not the unwrapped standard encoding")
	}
	decoded, _ := os.ReadFile(at("leaf-decoded.der"))
	if !slices.Equal(decoded, p.leaf.cert.Raw) {
		t.Error("FromBase64 did not restore the bytes")
	}

	t.Run("FromBase64 accepts wrapped and unpadded input", func(t *testing.T) {
		for name, content := range map[string]string{
			"padded.b64":   "  aGVsbG8gd29ybGQ=\n",
			"unpadded.b64": "aGVsbG8gd29ybGQ\n",
		} {
			dest := at(name + ".out")
			if err := eng.FromBase64(ctx, write(t, out, name, []byte(content)), dest); err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			if got, _ := os.ReadFile(dest); string(got) != "hello world" {
				t.Errorf("%s: got %q", name, got)
			}
		}
	})

	t.Run("each conversion refuses the wrong kind of input", func(t *testing.T) {
		for name, err := range map[string]error{
			"ToDER cert from a key":      eng.ToDER(ctx, p.keyPath, at("x1"), false, ""),
			"ToDER key from a cert":      eng.ToDER(ctx, p.leafPath, at("x2"), true, ""),
			"FromDER from PEM":           eng.FromDER(ctx, p.leafPath, at("x3"), false, ""),
			"FromDER key from a cert":    eng.FromDER(ctx, at("leaf.der"), at("x4"), true, ""),
			"FromDER cert from a key":    eng.FromDER(ctx, at("key.der"), at("x5"), false, ""),
			"FromDER missing input":      eng.FromDER(ctx, at("missing"), at("x6"), false, ""),
			"FromBase64 from PEM":        eng.FromBase64(ctx, p.leafPath, at("x7")),
			"FromBase64 from text":       eng.FromBase64(ctx, write(t, out, "t.txt", []byte("not base64!")), at("x8")),
			"ToBase64 missing input":     eng.ToBase64(ctx, at("missing"), at("x9")),
			"ToPFX with a cert as key":   eng.ToPFX(ctx, p.leafPath, p.leafPath, at("x10"), "", "", ""),
			"ToPFX with a key as cert":   eng.ToPFX(ctx, p.keyPath, p.keyPath, at("x11"), "", "", ""),
			"Combine with a cert as key": eng.CombinePEM(ctx, p.leafPath, p.leafPath, at("x12"), "", ""),
			"Combine with a missing CA":  eng.CombinePEM(ctx, p.leafPath, p.keyPath, at("x13"), at("missing"), ""),
		} {
			if err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
		// A refused conversion leaves no output and no temp file.
		for _, name := range listDir(t, out) {
			if strings.HasPrefix(name, "x") || strings.HasPrefix(name, ".certconv-") {
				t.Errorf("left behind: %s", name)
			}
		}
	})
}

func TestCombinePEM_KeepsEveryBlockReadable(t *testing.T) {
	ctx := context.Background()
	eng := NewDefaultEngine()
	p := newPKI(t)
	strip := func(b []byte) []byte { return []byte(strings.TrimRight(string(b), "\n")) }

	for _, tc := range []struct {
		label     string
		cert, key []byte
		withCA    bool
	}{
		{"files that end in a newline", p.leaf.certPEM(), p.leaf.keyPEM(t), false},
		{"files that end in a newline, with CA", p.leaf.certPEM(), p.leaf.keyPEM(t), true},
		{"files with no final newline", strip(p.leaf.certPEM()), strip(p.leaf.keyPEM(t)), false},
		{"files with no final newline, with CA", strip(p.leaf.certPEM()), strip(p.leaf.keyPEM(t)), true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			dir := t.TempDir()
			certPath, keyPath := write(t, dir, "c.pem", tc.cert), write(t, dir, "k.pem", tc.key)
			caPath := ""
			// Joined with exactly one newline after each part.
			want := string(strip(tc.cert)) + "\n" + string(strip(tc.key)) + "\n"
			wantTypes := []string{"CERTIFICATE", "EC PRIVATE KEY"}
			if tc.withCA {
				caPath = p.rootPath
				want += string(p.root.certPEM())
				wantTypes = append(wantTypes, "CERTIFICATE")
			}
			dest := filepath.Join(dir, "combined.pem")
			if err := eng.CombinePEM(ctx, certPath, keyPath, dest, caPath, ""); err != nil {
				t.Fatal(err)
			}
			got, _ := os.ReadFile(dest)
			if string(got) != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
			var types []string
			for rest := got; ; {
				var block *pem.Block
				block, rest = pem.Decode(rest)
				if block == nil {
					break
				}
				types = append(types, block.Type)
			}
			if !slices.Equal(types, wantTypes) {
				t.Errorf("readable blocks: %v, want %v", types, wantTypes)
			}
			if ft, _ := DetectType(dest); ft != FileTypeCombined {
				t.Errorf("result is detected as %q", ft)
			}
		})
	}
}

// racingExecutor stands in for openssl writing its output, while another
// process creates the destination in the window between the first check and
// the commit.
type racingExecutor struct {
	dest     string
	payload  []byte
	exported []byte // what the PFX was made of
}

func (r *racingExecutor) Run(ctx context.Context, args ...string) ([]byte, []byte, error) {
	return r.RunWithExtraFiles(ctx, nil, args...)
}

func (r *racingExecutor) RunWithExtraFiles(ctx context.Context, files []ExtraFile, args ...string) ([]byte, []byte, error) {
	i := slices.Index(args, "-out")
	if slices.Contains(args, "-nokeys") {
		return r.exported, nil, nil
	}
	if slices.Contains(args, "-export") {
		r.exported = files[len(files)-1].Data
	}
	mayHoldKey := slices.Contains(args, "-export") || slices.Contains(args, "-nocerts") || args[0] == "pkey" && !slices.Contains(args, "-pubout")
	if i < 0 && !mayHoldKey {
		return (&OSExecutor{}).RunWithExtraFiles(ctx, files, args...)
	}
	if r.payload != nil && i >= 0 {
		if err := os.WriteFile(args[i+1], r.payload, 0o600); err != nil {
			return nil, nil, err
		}
	}
	if r.dest != "" {
		if err := os.WriteFile(r.dest, []byte("someone else's file"), 0o600); err != nil {
			return nil, nil, err
		}
	}
	if mayHoldKey {
		return r.payload, nil, nil
	}
	return nil, nil, nil
}

// docs/INTERNALS.md, "Layer 3": the link "gives ... a hard guarantee in the
// race-condition case". The loser of the race must be told, and must not
// report the other process's file as its own output.
func TestConversions_LoseTheRaceForADestinationCleanly(t *testing.T) {
	ctx := context.Background()
	p := newPKI(t)
	in := t.TempDir()
	derKey := write(t, in, "key.der", []byte{0x30, 0x03, 0x02, 0x01, 0x00})
	// Certificates crypto/x509 rejects, so the conversion goes to openssl.
	oddPEM := write(t, in, "odd.pem", []byte("-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n"))
	oddDER := write(t, in, "odd.der", []byte{0x30, 0x03, 0x02, 0x01, 0x00})

	ops := map[string]func(eng *Engine, dest string) error{
		"ToPFX":        func(eng *Engine, dest string) error { return eng.ToPFX(ctx, p.leafPath, p.keyPath, dest, "", "", "") },
		"ToDER key":    func(eng *Engine, dest string) error { return eng.ToDER(ctx, p.keyPath, dest, true, "") },
		"ToDER cert":   func(eng *Engine, dest string) error { return eng.ToDER(ctx, oddPEM, dest, false, "") },
		"FromDER key":  func(eng *Engine, dest string) error { return eng.FromDER(ctx, derKey, dest, true, "") },
		"FromDER cert": func(eng *Engine, dest string) error { return eng.FromDER(ctx, oddDER, dest, false, "") },
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			dest := filepath.Join(dir, "out")
			err := op(NewEngine(&racingExecutor{dest: dest, payload: []byte("converted")}), dest)

			var exists *OutputExistsError
			if !errors.As(err, &exists) || exists.Path != dest {
				t.Fatalf("got %v, want an OutputExistsError for %s", err, dest)
			}
			if got, _ := os.ReadFile(dest); string(got) != "someone else's file" {
				t.Errorf("the other process's file now holds %q", got)
			}
			if got := listDir(t, dir); !slices.Equal(got, []string{"out"}) {
				t.Errorf("directory holds %v, want only the other process's file", got)
			}
		})

		t.Run(name+" succeeds when nobody else is writing", func(t *testing.T) {
			dir := t.TempDir()
			dest := filepath.Join(dir, "out")
			if err := op(NewEngine(&racingExecutor{payload: []byte("converted")}), dest); err != nil {
				t.Fatal(err)
			}
			if got, _ := os.ReadFile(dest); string(got) != "converted" {
				t.Errorf("output holds %q", got)
			}
			if got := listDir(t, dir); !slices.Equal(got, []string{"out"}) {
				t.Errorf("directory holds %v, want only the output", got)
			}
		})
	}

	// openssl exiting 0 without writing anything is not a conversion, and an
	// empty file must not be left where the output was asked for.
	for name, op := range ops {
		t.Run(name+" reports an empty result and publishes nothing", func(t *testing.T) {
			dir := t.TempDir()
			err := op(NewEngine(&racingExecutor{}), filepath.Join(dir, "out"))
			if !errors.Is(err, ErrEmptyOutput) {
				t.Errorf("got %v, want ErrEmptyOutput", err)
			}
			if got := listDir(t, dir); len(got) != 0 {
				t.Errorf("directory holds %v, want nothing", got)
			}
		})
	}
	t.Run("FromPFX reports an empty result and publishes nothing", func(t *testing.T) {
		dir := t.TempDir()
		pfx := filepath.Join(t.TempDir(), "bundle.pfx")
		if err := NewDefaultEngine().ToPFX(ctx, p.leafPath, p.keyPath, pfx, "", "", ""); err != nil {
			t.Fatal(err)
		}
		_, err := NewEngine(&racingExecutor{}).FromPFX(ctx, pfx, dir, "")
		if !errors.Is(err, ErrEmptyOutput) {
			t.Errorf("got %v, want ErrEmptyOutput", err)
		}
		if got := listDir(t, dir); len(got) != 0 {
			t.Errorf("directory holds %v, want nothing", got)
		}
	})

	t.Run("a failing openssl reports its own words and leaves nothing", func(t *testing.T) {
		failing := &scriptedExecutor{answer: func([]string) (string, string, error) { return "", " unable to load key \n", errExit }}
		silent := &scriptedExecutor{answer: func([]string) (string, string, error) { return "", "", errExit }}
		for name, op := range ops {
			if name == "ToPFX" {
				continue // its first openssl call is the key match, covered elsewhere
			}
			dir := t.TempDir()
			err := op(NewEngine(failing), filepath.Join(dir, "out"))
			if err == nil || !strings.Contains(err.Error(), "unable to load key") || strings.Contains(err.Error(), "exit status") {
				t.Errorf("%s: got %v", name, err)
			}
			if err := op(NewEngine(silent), filepath.Join(dir, "out")); !errors.Is(err, errExit) {
				t.Errorf("%s, silent: got %v", name, err)
			}
			if got := listDir(t, dir); len(got) != 0 {
				t.Errorf("%s: left %v behind", name, got)
			}
		}
	})
}

func TestVerifyChain(t *testing.T) {
	ctx := context.Background()

	t.Run("against real certificates", func(t *testing.T) {
		eng := NewDefaultEngine()
		p := newPKI(t)
		stranger := issue(t, "another root", nil, issueOptions{ca: true})
		other := &pki{rootPath: write(t, p.dir, "other-root.pem", stranger.certPEM())}
		ok, err := eng.VerifyChain(ctx, p.leafPath, p.rootPath)
		if err != nil || !ok.Valid || ok.Details != "" || !strings.HasSuffix(ok.Output, ": OK") {
			t.Errorf("own root: got %+v, %v", ok, err)
		}
		bad, err := eng.VerifyChain(ctx, p.leafPath, other.rootPath)
		if err != nil || bad.Valid || bad.Details != "Certificate issuer not found in CA bundle" {
			t.Errorf("another root: got %+v, %v", bad, err)
		}
	})

	for _, tc := range []struct {
		label, stdout, stderr string
		err                   error
		valid                 bool
		details               string
	}{
		{"ok", "stdin: OK\n", "", nil, true, ""},
		{"OK printed but openssl failed", "stdin: OK\n", "", errExit, false, ""},
		{"OK about something else", "stdin2: OK\nx stdin: OK\nstdin: OK?\n", "", nil, false, ""},
		{"expired", "", "stdin: CN = x\nerror 10 at 0 depth lookup: certificate has expired\n", errExit, false, "Certificate or CA has expired"},
		{"expired, older wording", "", "stdin: Certificate Expire date passed\n", errExit, false, "Certificate or CA has expired"},
		{"unknown issuer", "", "stdin: unable to get local issuer certificate\n", errExit, false, "Certificate issuer not found in CA bundle"},
		{"self-signed", "", "stdin: self-signed certificate\n", errExit, false, "Certificate is self-signed"},
		{"self signed, older wording", "", "stdin: self signed certificate in chain\n", errExit, false, "Certificate is self-signed"},
		{"signed alone is not self-signed", "", "stdin: unsigned attribute\n", errExit, false, ""},
		{"self alone is not self-signed", "", "stdin: the file itself is unreadable\n", errExit, false, ""},
		{"everything at once", "stdin: self-signed\n", "unable to get local issuer; expired\n", errExit, false,
			"Certificate or CA has expired; Certificate issuer not found in CA bundle; Certificate is self-signed"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			exec := &scriptedExecutor{answer: func([]string) (string, string, error) { return tc.stdout, tc.stderr, tc.err }}
			dir := t.TempDir()
			certPath, caPath := write(t, dir, "leaf.pem", []byte(fakeCertPEM)), write(t, dir, "ca.pem", []byte(fakeCertPEM+fakeCertPEM))
			got, err := NewEngine(exec).VerifyChain(ctx, certPath, caPath)
			if err != nil {
				t.Fatal(err)
			}
			want := VerifyResult{Valid: tc.valid, Details: tc.details, Output: strings.ReplaceAll(strings.TrimSpace(tc.stdout+tc.stderr), "stdin: ", certPath+": ")}
			if *got != want {
				t.Errorf("got %+v, want %+v", *got, want)
			}
			if call := exec.calls[0]; !slices.Equal(call, []string{"verify", "-CAfile", caPath}) {
				t.Fatalf("ran openssl %v", call)
			}
			if files := exec.files[0]; len(files) != 1 || !files[0].Stdin || string(files[0].Data) != fakeCertPEM {
				t.Errorf("gave openssl %v", files)
			}
		})
	}
}

func TestMatchKeyToCert_ComparesThePublicKeysOnly(t *testing.T) {
	ctx := context.Background()
	const (
		keyA = "-----BEGIN PUBLIC KEY-----\nAAAA\nBBBB\n-----END PUBLIC KEY-----\n"
		keyB = "-----BEGIN PUBLIC KEY-----\nAAAA\nCCCC\n-----END PUBLIC KEY-----\n"
		// The same key as keyA: wrapping, indentation, line endings and text
		// outside the block are not part of the key.
		keyAOddlyWrapped = "read EC key\r\n-----BEGIN PUBLIC KEY-----\r\n  AA\r\n\r\nAABB\r\nBB\r\n-----END PUBLIC KEY-----\r\nwriting EC key\r\n"
	)
	dir := t.TempDir()
	certPath, keyPath := write(t, dir, "c.pem", []byte(fakeCertPEM)), write(t, dir, "k.pem", []byte(unencryptedKey))
	match := func(certOut, keyOut string) (*MatchResult, error) {
		exec := &scriptedExecutor{answer: func(args []string) (string, string, error) {
			if args[0] == "x509" {
				return certOut, "", nil
			}
			return keyOut, "", nil
		}}
		return NewEngine(exec).MatchKeyToCert(ctx, certPath, keyPath, "")
	}

	for label, tc := range map[string]struct {
		cert, key string
		want      bool
	}{
		"same key":                {keyA, keyA, true},
		"same key, other framing": {keyA, keyAOddlyWrapped, true},
		"framing on the cert":     {keyAOddlyWrapped, keyA, true},
		"different key":           {keyA, keyB, false},
		// Everything openssl printed is compared, not just the first block.
		"differs in a later block": {keyA + keyB, keyA + keyA, false},
	} {
		got, err := match(tc.cert, tc.key)
		if err != nil || got.Match != tc.want {
			t.Errorf("%s: got %+v, %v; want match=%v", label, got, err, tc.want)
		}
	}
	// With nothing to compare there is no answer, which is not "no match".
	for label, tc := range map[string][2]string{
		"no key output":         {keyA, "unable to load key\n"},
		"no certificate output": {"", keyA},
		"neither":               {"", ""},
		"empty block":           {keyA, "-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n"},
	} {
		if got, err := match(tc[0], tc[1]); err == nil {
			t.Errorf("%s: got %+v, want an error", label, got)
		}
	}

	t.Run("openssl failures", func(t *testing.T) {
		for _, failAt := range []string{"x509", "pkey"} {
			for _, stderr := range []string{" could not read \n", ""} {
				exec := &scriptedExecutor{answer: func(args []string) (string, string, error) {
					if args[0] == failAt {
						return "", stderr, errExit
					}
					return keyA, "", nil
				}}
				_, err := NewEngine(exec).MatchKeyToCert(ctx, certPath, keyPath, "")
				if stderr == "" && !errors.Is(err, errExit) {
					t.Errorf("%s, silent: got %v", failAt, err)
				}
				if stderr != "" && (err == nil || !strings.HasSuffix(err.Error(), ": could not read")) {
					t.Errorf("%s: got %v", failAt, err)
				}
			}
		}
	})

}

// A Java-style trust store is a PKCS#12 file with certificates and no key.
func TestParsePFXCertificates_TrustStore(t *testing.T) {
	root := issue(t, "root", nil, issueOptions{ca: true})
	other := issue(t, "other", nil, issueOptions{ca: true})

	store, err := pkcs12.Modern.EncodeTrustStore([]*x509.Certificate{root.cert, other.cert}, "pw")
	if err != nil {
		t.Fatal(err)
	}
	first, all, err := ParsePFXCertificates(store, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if !first.Equal(root.cert) || len(all) != 2 || !all[0].Equal(root.cert) || !all[1].Equal(other.cert) {
		t.Errorf("got first %v and %d certificates", first.Subject, len(all))
	}
	s, err := summaryInProcess("trust.p12", store, "pw")
	if err != nil || s.Subject != "CN=root" || s.FileType != FileTypePFX {
		t.Errorf("summary: got %+v, %v", s, err)
	}
	if _, _, err := ParsePFXCertificates(store, "wrong"); !IsPFXIncorrectPassword(err) {
		t.Errorf("wrong password: got %v", err)
	}

	empty, err := pkcs12.Modern.EncodeTrustStore(nil, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if first, all, err := ParsePFXCertificates(empty, "pw"); err == nil {
		t.Errorf("an empty store gave %v and %d certificates, want an error", first, len(all))
	}

	if _, _, err := ParsePFXCertificates([]byte("not a pfx"), ""); !errors.Is(err, ErrPFXNotPKCS12) {
		t.Errorf("garbage: got %v", err)
	}
}

// OpenSSL 3 needs -legacy to read PFX files made with old ciphers. The retry
// is for that failure alone.
func TestPFX_RetriesWithLegacyOnlyForAProviderFailure(t *testing.T) {
	ctx := context.Background()
	const providerFailure = "error:0308010C:digital envelope routines:inner_evp_generic_fetch:unsupported"

	for _, tc := range []struct {
		label, firstStderr string
		firstErr           error
		wantCalls          int
		wantErr            error
	}{
		{"success", "", nil, 1, nil},
		// openssl can print warnings on a run that worked.
		{"success with provider noise", providerFailure, nil, 1, nil},
		{"wrong password", "Mac verify error: invalid password?", errExit, 1, ErrPFXIncorrectPassword},
		{"silent failure", "", errExit, 1, errExit},
		{"provider failure", providerFailure, errExit, 2, nil},
		{"provider failure, truncated message", "INNER_EVP_GENERIC_FETCH:UNSUP", errExit, 2, nil},
	} {
		t.Run(tc.label, func(t *testing.T) {
			exec := &scriptedExecutor{}
			exec.answer = func(args []string) (string, string, error) {
				if len(exec.calls) == 1 {
					return "first run", tc.firstStderr, tc.firstErr
				}
				return "legacy run", "", nil
			}
			got, err := NewEngine(exec).PFXCertsPEM(ctx, "old.pfx", "")
			if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && err != nil) {
				t.Fatalf("got %v, want %v", err, tc.wantErr)
			}
			if len(exec.calls) != tc.wantCalls {
				t.Fatalf("openssl ran %d times: %v", len(exec.calls), exec.calls)
			}
			first := []string{"pkcs12", "-in", "old.pfx", "-nokeys", "-passin", "fd:3"}
			if !slices.Equal(exec.calls[0], first) {
				t.Errorf("first run: %v", exec.calls[0])
			}
			wantOut := "first run"
			if tc.wantCalls == 2 {
				wantOut = "legacy run"
				if want := slices.Insert(slices.Clone(first), 1, "-legacy"); !slices.Equal(exec.calls[1], want) {
					t.Errorf("retry: %v, want %v", exec.calls[1], want)
				}
			}
			if err == nil && string(got) != wantOut {
				t.Errorf("got output %q, want %q", got, wantOut)
			}
		})
	}

	t.Run("still failing after the retry is reported as a legacy PFX", func(t *testing.T) {
		exec := &scriptedExecutor{answer: func([]string) (string, string, error) { return "", providerFailure, errExit }}
		_, err := NewEngine(exec).PFXCertsPEM(ctx, "old.pfx", "")
		if !errors.Is(err, ErrPFXLegacyUnsupported) || len(exec.calls) != 2 {
			t.Errorf("got %v after %d runs", err, len(exec.calls))
		}
	})
}

func TestPFXReadErrors_AreClassifiedByWhatOpenSSLSaid(t *testing.T) {
	ctx := context.Background()
	for stderr, want := range map[string]error{
		"Mac verify error: invalid password?":                            ErrPFXIncorrectPassword,
		"MAC VERIFY FAILURE":                                             ErrPFXIncorrectPassword,
		"error:11800071:PKCS12 routines:PKCS12_parse:mac verify failure": ErrPFXIncorrectPassword,
		"bad decrypt":                             ErrPFXIncorrectPassword,
		"The password was incorrect":              ErrPFXIncorrectPassword,
		"expecting an asn1 sequence":              ErrPFXNotPKCS12,
		"this is not a PKCS12 file":               ErrPFXNotPKCS12,
		"this is not a PKCS#12 file":              ErrPFXNotPKCS12,
		"asn1 encoding routines: wrong tag":       ErrPFXNotPKCS12,
		"ASN1 lib: nested asn1 error":             ErrPFXNotPKCS12,
		"asn1 encoding routines: not enough data": ErrPFXNotPKCS12,
		"asn1 error, Type=PKCS12":                 ErrPFXNotPKCS12,
	} {
		exec := &scriptedExecutor{answer: func([]string) (string, string, error) { return "", "  " + stderr + "\n", errExit }}
		_, err := NewEngine(exec).PFXCertsPEM(ctx, "x.pfx", "")
		if !errors.Is(err, want) || !strings.HasSuffix(err.Error(), ": "+stderr) {
			t.Errorf("%q: got %v, want %v carrying the message", stderr, err, want)
		}
	}
	// Half a clue is not a classification.
	for _, stderr := range []string{"password required", "that was incorrect", "wrong tag", "asn1 trouble", "unable to load"} {
		exec := &scriptedExecutor{answer: func([]string) (string, string, error) { return "", stderr, errExit }}
		_, err := NewEngine(exec).PFXCertsPEM(ctx, "x.pfx", "")
		for _, known := range []error{ErrPFXIncorrectPassword, ErrPFXNotPKCS12, ErrPFXLegacyUnsupported} {
			if errors.Is(err, known) {
				t.Errorf("%q was classified as %v", stderr, known)
			}
		}
		if err == nil || !strings.HasSuffix(err.Error(), ": "+stderr) {
			t.Errorf("%q: got %v, want the message itself", stderr, err)
		}
	}
}

// FromPFX runs openssl three times over the same file. Having learned on the
// first run that the file needs -legacy, it does not fail first on the others.
func TestFromPFX_AsksForLegacyOnceItKnows(t *testing.T) {
	ctx := context.Background()
	in := t.TempDir()
	oldPFX := write(t, in, "old.pfx", []byte("pfx"))
	newPFX := write(t, in, "new.pfx", []byte("pfx"))

	// An openssl that reads old.pfx only with -legacy, and writes which way it
	// was asked into whatever it produces.
	var runs []string
	exec := &scriptedExecutor{answer: func(args []string) (string, string, error) {
		legacy := slices.Contains(args, "-legacy")
		runs = append(runs, fmt.Sprintf("%s legacy=%v", filepath.Base(args[slices.Index(args, "-in")+1]), legacy))
		if slices.Contains(args, oldPFX) && !legacy {
			return "", "error:0308010C:digital envelope routines:inner_evp_generic_fetch:unsupported", errExit
		}
		if slices.Contains(args, "-cacerts") {
			return "", "", nil // no CA certificates in the file
		}
		// Like openssl: to the file named by -out, or else to stdout.
		content := fmt.Sprintf("legacy=%v", legacy)
		if out := slices.Index(args, "-out"); out >= 0 {
			return "", "", os.WriteFile(args[out+1], []byte(content), 0o600)
		}
		return content, "", nil
	}}
	eng := NewEngine(exec)
	contents := func(res *FromPFXResult) []string {
		c, _ := os.ReadFile(res.CertFile)
		k, _ := os.ReadFile(res.KeyFile)
		return []string{string(c), string(k), res.CAFile}
	}

	res, err := eng.FromPFX(ctx, oldPFX, t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"old.pfx legacy=false", "old.pfx legacy=true", "old.pfx legacy=true", "old.pfx legacy=true"}; !slices.Equal(runs, want) {
		t.Errorf("legacy file: runs were %v", runs)
	}
	if got := contents(res); !slices.Equal(got, []string{"legacy=true", "legacy=true", ""}) {
		t.Errorf("legacy file: outputs hold %v", got)
	}

	// What was learned about one file says nothing about the next.
	runs = nil
	res, err = eng.FromPFX(ctx, newPFX, t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"new.pfx legacy=false", "new.pfx legacy=false", "new.pfx legacy=false"}; !slices.Equal(runs, want) {
		t.Errorf("modern file: runs were %v", runs)
	}
	if got := contents(res); !slices.Equal(got, []string{"legacy=false", "legacy=false", ""}) {
		t.Errorf("modern file: outputs hold %v", got)
	}
}

// FromPFX reads everything from openssl's stdout and writes the files. Every file must be what openssl writes when given -out for each.
func TestFromPFX_FilesAreWhatOpenSSLWrites(t *testing.T) {
	ctx := context.Background()
	real := &OSExecutor{}
	p := newPKI(t)
	modern := filepath.Join(p.dir, "modern.pfx")
	if err := NewDefaultEngine().ToPFX(ctx, p.leafPath, p.keyPath, modern, "pw", p.rootPath, ""); err != nil {
		t.Fatal(err)
	}
	// RC2 is only in OpenSSL 3's legacy provider, so this one needs -legacy.
	legacyData, err := pkcs12.LegacyRC2.Encode(p.leaf.key, p.leaf.cert, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	legacyPFX := write(t, p.dir, "legacy.pfx", legacyData)

	for _, tc := range []struct{ label, pfx, password string }{
		{"with a CA certificate", modern, "pw"},
		{"legacy ciphers, no CA", legacyPFX, ""},
	} {
		t.Run(tc.label, func(t *testing.T) {
			secret := []ExtraFile{{Data: []byte(tc.password)}}
			var legacy []string
			if _, stderr, err := real.RunWithExtraFiles(ctx, secret, "pkcs12", "-in", tc.pfx, "-noout", "-passin", "fd:3"); err != nil {
				if !isPKCS12LegacyProviderError(stderr) {
					t.Fatalf("openssl: %v %s", err, stderr)
				}
				legacy = []string{"-legacy"}
			}
			reference := func(flags ...string) string {
				out := filepath.Join(t.TempDir(), "out")
				args := slices.Concat([]string{"pkcs12"}, legacy, []string{"-in", tc.pfx}, flags, []string{"-passin", "fd:3", "-out", out})
				if _, stderr, err := real.RunWithExtraFiles(ctx, secret, args...); err != nil {
					t.Fatalf("openssl %v: %v %s", args, err, stderr)
				}
				data, _ := os.ReadFile(out)
				return string(data)
			}

			res, err := NewDefaultEngine().FromPFX(ctx, tc.pfx, filepath.Join(t.TempDir(), "new"), tc.password)
			if err != nil {
				t.Fatal(err)
			}
			read := func(path string) string {
				data, _ := os.ReadFile(path)
				return string(data)
			}
			if got, want := read(res.CertFile), reference("-clcerts", "-nokeys"); got != want || want == "" {
				t.Errorf("certificate differs from openssl's:\n%s\nwant:\n%s", got, want)
			}
			if got, want := read(res.KeyFile), reference("-nocerts", "-nodes"); got != want || want == "" {
				t.Error("key differs from openssl's")
			}
			wantCA := reference("-cacerts", "-nokeys")
			if (res.CAFile != "") != strings.Contains(wantCA, "BEGIN CERTIFICATE") || (res.CAFile != "" && read(res.CAFile) != wantCA) {
				t.Errorf("CA file %q differs from openssl's (%d bytes)", res.CAFile, len(wantCA))
			}
		})
	}

	t.Run("a file that cannot be opened creates nothing", func(t *testing.T) {
		parent := t.TempDir()
		for label, tc := range map[string]struct{ pfx, password, want string }{
			"wrong password": {modern, "wrong", "invalid PFX or wrong password: incorrect password"},
			"not a PFX":      {write(t, t.TempDir(), "junk.pfx", []byte("junk")), "", "file is not a valid PKCS#12/PFX file"},
		} {
			_, err := NewDefaultEngine().FromPFX(ctx, tc.pfx, filepath.Join(parent, "out"), tc.password)
			if err == nil || err.Error() != tc.want {
				t.Errorf("%s: got %v, want %q", label, err, tc.want)
			}
		}
		if got := listDir(t, parent); len(got) != 0 {
			t.Errorf("created %v", got)
		}
	})
}
