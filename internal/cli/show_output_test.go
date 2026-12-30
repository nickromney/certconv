package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nickromney/certconv/internal/cert"
)

// fixedCert is the same certificate on every run, so that certconv's output
// for it can be compared byte for byte.
func fixedCert(t *testing.T) []byte {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0xabc),
		Subject:      pkix.Name{Country: []string{"GB"}, Organization: []string{"Acme, Ltd"}, CommonName: "fixed.example"},
		NotBefore:    time.Date(2020, 2, 5, 15, 53, 38, 0, time.UTC),
		NotAfter:     time.Date(2120, 11, 25, 1, 2, 3, 0, time.UTC),
		DNSNames:     []string{"fixed.example"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// Scripts read this output. The date format, the field names and their order
// are part of it.
func TestShow_OutputIsUnchanged(t *testing.T) {
	der := fixedCert(t)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	spki, err := x509.MarshalPKIXPublicKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)).Public())
	if err != nil {
		t.Fatal(err)
	}

	const (
		certText = "\n" +
			"  File: PATH\n" +
			"  Type: TYPE\n" +
			"\n" +
			"  Subject: CN=fixed.example,O=Acme\\, Ltd,C=GB\n" +
			"  Issuer: CN=fixed.example,O=Acme\\, Ltd,C=GB\n" +
			"  Not Before: Feb  5 15:53:38 2020 GMT\n" +
			"  Not After: Nov 25 01:02:03 2120 GMT\n" +
			"  Serial: ABC\n" +
			"\n"
		certJSON  = `{"File":"PATH","FileType":"TYPE","Subject":"CN=fixed.example,O=Acme\\, Ltd,C=GB","Issuer":"CN=fixed.example,O=Acme\\, Ltd,C=GB","NotBefore":"Feb  5 15:53:38 2020 GMT","NotAfter":"Nov 25 01:02:03 2120 GMT","Serial":"ABC","KeyType":"","PublicKeyAlgorithm":"","PublicKeyComment":"","SANs":["fixed.example"],"SignatureAlgorithm":"Ed25519","PublicKeyInfo":"Ed25519","KeyUsage":["Digital Signature"],"ExtKeyUsage":["Server Auth"],"IsCA":false,"IsSelfSigned":true,"Fingerprint":"FINGERPRINT"}` + "\n"
		otherJSON = `{"File":"PATH","FileType":"TYPE","Subject":"","Issuer":"","NotBefore":"","NotAfter":"","Serial":"","KeyType":"KEYTYPE","PublicKeyAlgorithm":"ALGORITHM","PublicKeyComment":"","SANs":null,"SignatureAlgorithm":"","PublicKeyInfo":"","KeyUsage":null,"ExtKeyUsage":null,"IsCA":false,"IsSelfSigned":false,"Fingerprint":""}` + "\n"
	)
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	for _, tc := range []struct {
		name               string
		data               []byte
		fileType           string
		keyType, algorithm string
		text, json         string
	}{
		{"cert.pem", certPEM, "cert", "", "", certText, certJSON},
		{"cert.der", der, "der", "", "", certText, certJSON},
		// Named as something else, but still read for what it is.
		{"der.crt", der, "der", "", "", certText, certJSON},
		{"pem.der", certPEM, "cert", "", "", certText, certJSON},
		{"cert.key", certPEM, "cert", "", "", certText, certJSON},
		{"key.pem", []byte("-----BEGIN PRIVATE KEY-----\nMAA=\n-----END PRIVATE KEY-----\n"), "key", "PKCS#8", "",
			"\n  File: PATH\n  Type: TYPE\n\n  Key Type: PKCS#8\n\n", otherJSON},
		{"public.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}), "public-key", "", "Ed25519",
			"\n  File: PATH\n  Type: TYPE\n\n\n", otherJSON},
		{"junk.der", []byte("this is not a certificate!"), "unknown", "", "",
			"\n  File: PATH\n  Type: TYPE\n\n\n", otherJSON},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name)
			if err := os.WriteFile(path, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			fill := strings.NewReplacer("PATH", path, "KEYTYPE", tc.keyType, "TYPE", tc.fileType,
				"ALGORITHM", tc.algorithm, "FINGERPRINT", cert.FormatCertFingerprint(parsed))
			for _, run := range []struct {
				args []string
				want string
			}{
				{[]string{"show", path, "--plain"}, tc.text},
				{[]string{path, "--plain"}, tc.text},
				{[]string{"show", path, "--json"}, tc.json},
			} {
				var out, errOut bytes.Buffer
				cmd := NewRootCmd(cert.NewDefaultEngine(), nil, BuildInfo{Version: "test"})
				cmd.SetOut(&out)
				cmd.SetErr(&errOut)
				cmd.SetArgs(run.args)
				if err := cmd.Execute(); err != nil || errOut.Len() != 0 {
					t.Fatalf("%v: %v, stderr %q", run.args, err, errOut.String())
				}
				if want := fill.Replace(run.want); out.String() != want {
					t.Errorf("%v: got\n%s\nwant\n%s", run.args, out.String(), want)
				}
			}
		})
	}
}
