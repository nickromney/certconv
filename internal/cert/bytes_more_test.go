package cert

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/nickromney/certconv/test/testutil"
)

func TestFormatSANs(t *testing.T) {
	for _, tc := range []struct {
		sans []string
		want string
	}{
		{nil, ""},
		{[]string{"a"}, "a"},
		{[]string{"a", "b", "c"}, "a, b, c"},
		{[]string{"a", "b", "c", "d"}, "a, b, c (+1 more)"},
		{[]string{"a", "b", "c", "d", "e"}, "a, b, c (+2 more)"},
	} {
		if got := FormatSANsShort(tc.sans); got != tc.want {
			t.Errorf("%v: got %q, want %q", tc.sans, got, tc.want)
		}
	}

	u, _ := url.Parse("spiffe://example/app")
	c := &x509.Certificate{
		DNSNames:       []string{"a.example", "b.example"},
		IPAddresses:    []net.IP{net.ParseIP("192.0.2.1")},
		EmailAddresses: []string{"ops@example"},
		URIs:           []*url.URL{u},
	}
	want := []string{"DNS: a.example", "DNS: b.example", "IP: 192.0.2.1", "Email: ops@example", "URI: spiffe://example/app"}
	if got := FormatSANsList(c); !slices.Equal(got, want) {
		t.Errorf("got %v", got)
	}
	if got := FormatSANsList(&x509.Certificate{}); len(got) != 0 {
		t.Errorf("no SANs: got %v", got)
	}
}

func TestSummaryFromBytes_PublicKeys(t *testing.T) {
	leaf := issue(t, "leaf", nil, issueOptions{})
	spki, err := x509.MarshalPKIXPublicKey(&leaf.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	good := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})
	corrupt := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("corrupt")})
	corruptRSA := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: []byte("corrupt")})

	for _, tc := range []struct {
		label, name   string
		data          []byte
		algo, comment string
	}{
		{"OpenSSH line", "id.pub", []byte("\n\nssh-ed25519 " + sshPayloadPadded + " me@host laptop\n"), "ssh-ed25519", "me@host laptop"},
		{"PEM", "key.pub", good, "ECDSA P-256", ""},
		{"after a certificate", "key.pub", slices.Concat(leaf.certPEM(), good), "ECDSA P-256", ""},
		// A second key is not described in place of the first.
		{"corrupt block first", "key.pub", slices.Concat(corrupt, corruptRSA, leaf.certPEM(), good), "", ""},
		{"nothing usable", "key.pub", slices.Concat(corrupt, corruptRSA), "", ""},
		{"empty", "key.pub", nil, "", ""},
	} {
		s, err := summaryInProcess(tc.name, tc.data, "")
		if err != nil {
			t.Errorf("%s: %v", tc.label, err)
			continue
		}
		if s.FileType != FileTypePublicKey || s.PublicKeyAlgorithm != tc.algo || s.PublicKeyComment != tc.comment {
			t.Errorf("%s: got %s %q %q", tc.label, s.FileType, s.PublicKeyAlgorithm, s.PublicKeyComment)
		}
	}
}

func TestParseCertBytes_FindsTheCertificateAmongOtherBlocks(t *testing.T) {
	leaf := issue(t, "leaf", nil, issueOptions{})
	c, err := ParseCertBytes(slices.Concat(leaf.keyPEM(t), leaf.certPEM()))
	if err != nil || !c.Equal(leaf.cert) {
		t.Errorf("key then certificate: got %v, %v", c, err)
	}
	if c, err := ParseCertBytes(leaf.cert.Raw); err != nil || !c.Equal(leaf.cert) {
		t.Errorf("DER: got %v, %v", c, err)
	}
	if _, err := ParseCertBytes(leaf.keyPEM(t)); err == nil {
		t.Error("a key alone parsed as a certificate")
	}
}

func TestCertDER_ReportsWhatOpenSSLSaid(t *testing.T) {
	// A certificate crypto/x509 rejects, so the conversion goes to openssl.
	path := write(t, t.TempDir(), "odd.pem", []byte(fakeCertPEM))
	for stderr, want := range map[string]string{
		"unable to load certificate": "convert to DER: unable to load certificate",
		"":                           "convert to DER: exit status 1",
	} {
		exec := &scriptedExecutor{answer: func([]string) (string, string, error) { return "", stderr, errExit }}
		_, err := NewEngine(exec).CertDER(context.Background(), path)
		if err == nil || err.Error() != want {
			t.Errorf("stderr %q: got %v, want %q", stderr, err, want)
		}
	}
	exec := &scriptedExecutor{answer: func([]string) (string, string, error) { return "DER", "", nil }}
	if got, err := NewEngine(exec).CertDER(context.Background(), path); err != nil || string(got) != "DER" {
		t.Errorf("got %q, %v", got, err)
	}
	if strings.Join(exec.calls[0], " ") != "x509 -outform DER -clrtrust -clrreject" {
		t.Errorf("ran %v", exec.calls[0])
	}
}

// CertDER answers in-process when it can. Whatever it answers must be exactly
// what openssl would have printed.
func TestCertDER_InProcessAnswerIsOpenSSLsAnswer(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	root := issue(t, "root", nil, issueOptions{ca: true})
	leaf := issue(t, "leaf", root, issueOptions{tweak: func(c *x509.Certificate) {
		c.DNSNames = []string{"leaf.example", "www.leaf.example"}
		c.IPAddresses = []net.IP{net.ParseIP("192.0.2.1")}
	}})
	rsaPair := testutil.MakeCertPair(t)

	inputs := map[string]string{
		"ECDSA":             write(t, dir, "leaf.pem", leaf.certPEM()),
		"RSA":               rsaPair.CertPath,
		"bundle, leaf last": write(t, dir, "bundle.pem", slices.Concat(root.certPEM(), leaf.certPEM())),
		"key then cert":     write(t, dir, "combined.pem", slices.Concat(leaf.keyPEM(t), leaf.certPEM())),
		"CRLF and comments": write(t, dir, "crlf.pem", []byte("subject=leaf\r\n"+strings.ReplaceAll(string(leaf.certPEM()), "\n", "\r\n"))),
	}
	for name, path := range inputs {
		want, stderr, err := (&OSExecutor{}).Run(ctx, "x509", "-in", path, "-outform", "DER")
		if err != nil {
			t.Fatalf("%s: openssl: %v %s", name, err, stderr)
		}
		exec := &scriptedExecutor{answer: func([]string) (string, string, error) { return "from openssl", "", nil }}
		got, err := NewEngine(exec).CertDER(ctx, path)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: in-process answer differs from openssl's (%d vs %d bytes, %v)", name, len(got), len(want), err)
		}
		if len(exec.calls) != 0 {
			t.Errorf("%s: openssl was run: %v", name, exec.calls)
		}
	}

	// What crypto/x509 cannot parse is still openssl's to answer.
	odd := write(t, dir, "odd.pem", []byte(fakeCertPEM))
	exec := &scriptedExecutor{answer: func([]string) (string, string, error) { return "from openssl", "", nil }}
	if got, err := NewEngine(exec).CertDER(ctx, odd); err != nil || string(got) != "from openssl" || len(exec.calls) != 1 {
		t.Errorf("fallback: got %q, %v after %d calls", got, err, len(exec.calls))
	}
	// And a file that is not a certificate is refused before either path.
	if _, err := NewEngine(exec).CertDER(ctx, write(t, dir, "k.pem", leaf.keyPEM(t))); err == nil || len(exec.calls) != 1 {
		t.Errorf("a key: got %v after %d calls", err, len(exec.calls))
	}
}
