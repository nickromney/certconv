package cert

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nickromney/certconv/test/testutil"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// A certificate on secp256k1, a curve openssl knows and crypto/x509 does not.
const secp256k1Cert = `-----BEGIN CERTIFICATE-----
MIIBSTCB8aADAgECAhQvGOyHhJi5za5UcvD6zSa0IKlE1TAKBggqhkjOPQQDAjAN
MQswCQYDVQQDDAJrMTAeFw0yNjEyMjYyMjU4MTBaFw0yODAxMzAyMjU4MTBaMA0x
CzAJBgNVBAMMAmsxMFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAEtTJ5bO81rwT+DWeD
0AF/PHasG4WOocH6OyqFsJd9mdAiUpWEQdclGpZsA4SaR7WWEuJPH/y9iXpY38Br
rhAGCqMyMDAwHQYDVR0OBBYEFJnjirA9qLljjkVLP8CoxIRd9jwBMA8GA1UdEwEB
/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgPi5rI2C5tA6XjFmcNQ6qNamigWn7
ogj9E+Pyru8Phv8CIDHM4B/1lHu+0IVKReYt4aUJJQpn/r1AmkPV5OMtF8O2
-----END CERTIFICATE-----
`

const noAnswer FileType = "no answer"

// A summary can come from crypto/x509 or from openssl, and which one answers
// depends on the file. This runs both over the same files. Where they differ
// today the difference is written down, so a new one fails, and so does one
// that goes away unnoticed.
func TestSummary_InProcessAgreesWithOpenSSL(t *testing.T) {
	ctx := context.Background()
	eng := NewDefaultEngine()
	dir := t.TempDir()

	// openssl pads a serial number to whole bytes, so only the last of these
	// may start with a zero digit.
	root := issue(t, "root", nil, issueOptions{ca: true, tweak: func(c *x509.Certificate) { c.SerialNumber = big.NewInt(0x1001) }})
	acme := issue(t, "Acme CA", nil, issueOptions{ca: true, tweak: func(c *x509.Certificate) {
		c.SerialNumber = big.NewInt(0x1002)
		c.Subject = pkix.Name{Country: []string{"GB"}, Organization: []string{"Acme, Ltd"}, CommonName: "Acme CA"}
	}})
	leaf := issue(t, "leaf", acme, issueOptions{tweak: func(c *x509.Certificate) {
		c.SerialNumber = big.NewInt(0x1003)
		c.Subject = pkix.Name{Country: []string{"GB"}, CommonName: "leaf", ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: []int{1, 2, 840, 113549, 1, 9, 1}, Value: "a@b.example"},
		}}
	}})
	shortSerial := issue(t, "short serial", nil, issueOptions{tweak: func(c *x509.Certificate) { c.SerialNumber = big.NewInt(0xa) }})

	pfx, err := pkcs12.Modern.Encode(root.key, root.cert, nil, "pw")
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&root.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	publicPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})
	k1, _ := pem.Decode([]byte(secp256k1Cert))
	p7b, err := os.ReadFile(makeP7B(t, t.TempDir(), write(t, t.TempDir(), "root.pem", root.certPEM())))
	if err != nil {
		t.Fatal(err)
	}
	sshPublic := []byte("ssh-ed25519 " + sshPayloadPadded + " me@host\n")

	// The same names, in the opposite order and with different escaping.
	acmeName := [2]string{`CN=Acme CA,O=Acme, Ltd,C=GB`, `C=GB, O=Acme, Ltd, CN=Acme CA`}
	leafName := [2]string{`CN=leaf,C=GB,1.2.840.113549.1.9.1=a@b.example`, `C=GB, CN=leaf, emailAddress=a@b.example`}
	sshDiffers := map[string][2]string{"PublicKeyAlgorithm": {"ssh-ed25519", ""}, "PublicKeyComment": {"me@host", ""}}
	leafDiffers := map[string][2]string{"Subject": leafName, "Issuer": acmeName}

	type testCase struct {
		name     string
		data     []byte
		password string
		// What each side says the file is. The rest of the summary is only
		// compared when they say the same.
		inProcess, openssl FileType
		// Fields that differ: the in-process value, then openssl's.
		differ map[string][2]string
	}
	same := func(name string, data []byte, ft FileType) testCase {
		return testCase{name: name, data: data, inProcess: ft, openssl: ft}
	}
	cases := []testCase{
		same("root.pem", root.certPEM(), FileTypeCert),
		same("root.crt", root.certPEM(), FileTypeCert),
		same("root.der", root.cert.Raw, FileTypeDER),
		same("combined.pem", slices.Concat(root.certPEM(), root.keyPEM(t)), FileTypeCombined),
		same("combined.key", slices.Concat(root.keyPEM(t), root.certPEM()), FileTypeCombined),
		same("crlf.pem", []byte(strings.ReplaceAll(string(root.certPEM()), "\n", "\r\n")), FileTypeCert),
		same("ec.key", root.keyPEM(t), FileTypeKey),
		same("rsa.key", []byte("-----BEGIN RSA PRIVATE KEY-----\nMAA=\n-----END RSA PRIVATE KEY-----\n"), FileTypeKey),
		same("p8.pem", []byte("-----BEGIN PRIVATE KEY-----\nMAA=\n-----END PRIVATE KEY-----\n"), FileTypeKey),
		same("odd.pub", []byte("neither kind of public key\n"), FileTypePublicKey),
		same("root.b64", []byte(base64.StdEncoding.EncodeToString(root.cert.Raw)), FileTypeBase64),
		same("notes.txt", []byte("this is not a certificate!\n"), FileTypeUnknown),
		{name: "root.pfx", data: pfx, password: "pw", inProcess: FileTypePFX, openssl: FileTypePFX},
		{name: "wrong-password.pfx", data: pfx, password: "wrong", inProcess: noAnswer, openssl: noAnswer},

		// Names, serial numbers and public keys are worded differently.
		{name: "leaf.pem", data: leaf.certPEM(), inProcess: FileTypeCert, openssl: FileTypeCert, differ: leafDiffers},
		{name: "leaf.der", data: leaf.cert.Raw, inProcess: FileTypeDER, openssl: FileTypeDER, differ: leafDiffers},
		{name: "serial.pem", data: shortSerial.certPEM(), inProcess: FileTypeCert, openssl: FileTypeCert, differ: map[string][2]string{"Serial": {"A", "0A"}}},
		{name: "public.pem", data: publicPEM, inProcess: FileTypePublicKey, openssl: FileTypePublicKey, differ: map[string][2]string{"PublicKeyAlgorithm": {"ECDSA P-256", "PEM"}}},
		{name: "corrupt-public.pem", data: []byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"), inProcess: FileTypePublicKey, openssl: FileTypePublicKey, differ: map[string][2]string{"PublicKeyAlgorithm": {"", "PEM"}}},

		// openssl does not know the OpenSSH format, and is never asked.
		{name: "id.pub", data: sshPublic, inProcess: FileTypePublicKey, openssl: FileTypePublicKey, differ: sshDiffers},
		{name: "id.txt", data: sshPublic, inProcess: FileTypePublicKey, openssl: FileTypePublicKey, differ: sshDiffers},

		// Only openssl can read these.
		{name: "k1.pem", data: []byte(secp256k1Cert), inProcess: noAnswer, openssl: FileTypeCert},
		{name: "k1.der", data: k1.Bytes, inProcess: FileTypeUnknown, openssl: FileTypeDER},
		{name: "root.p7b", data: p7b, inProcess: noAnswer, openssl: FileTypeP7B},

		// The name and the content disagree. In process the content wins; the
		// openssl side starts from DetectType, which trusts .key.
		{name: "der.crt", data: root.cert.Raw, inProcess: FileTypeDER, openssl: FileTypeDER},
		{name: "base64.txt", data: []byte("aGVsbG8gd29ybGQ=\n"), inProcess: FileTypeBase64, openssl: FileTypeUnknown},
		{name: "pem.der", data: root.certPEM(), inProcess: FileTypeCert, openssl: FileTypeCert},
		{name: "junk.der", data: []byte("this is not a certificate!"), inProcess: FileTypeUnknown, openssl: noAnswer},
		{name: "cert.key", data: root.certPEM(), inProcess: FileTypeCert, openssl: FileTypeKey},
		{name: "ssh.key", data: sshPublic, inProcess: FileTypePublicKey, openssl: FileTypeKey},
		{name: "indented.pem", data: []byte("  -----BEGIN PRIVATE KEY-----\n"), inProcess: FileTypeKey, openssl: FileTypeUnknown},
		{name: "long-line.pem", data: slices.Concat(root.certPEM(), []byte(strings.Repeat("!", 70_000))), inProcess: FileTypeCert, openssl: noAnswer},
	}

	fixtures := map[string][2]FileType{
		"bad-cert-garbage.pem": {noAnswer, noAnswer},
		"bad-der.bin":          {FileTypeUnknown, FileTypeUnknown},
		"bad-empty.pem":        {FileTypeUnknown, FileTypeUnknown},
		"bad-key-garbage.pem":  {noAnswer, noAnswer},
		"bad-no-header.pem":    {FileTypeUnknown, FileTypeUnknown},
		"bad.pfx":              {noAnswer, noAnswer},
		"cert-as-pfx.pfx":      {noAnswer, noAnswer},
	}
	fixtureDir := filepath.Join(testutil.RepoRoot(t), "test", "fixtures")
	if got, want := listDir(t, fixtureDir), slices.Sorted(maps.Keys(fixtures)); !slices.Equal(got, want) {
		t.Errorf("test/fixtures holds %v; this test knows %v", got, want)
	}
	for name, want := range fixtures {
		data, err := os.ReadFile(filepath.Join(fixtureDir, name))
		if err != nil {
			t.Fatal(err)
		}
		cases = append(cases, testCase{name: name, data: data, inProcess: want[0], openssl: want[1]})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := write(t, dir, tc.name, tc.data)
			inProcess, inProcessErr := summaryInProcess(path, tc.data, tc.password)
			openssl, opensslErr := eng.summaryFromOpenSSL(ctx, path, tc.password)

			for _, side := range []struct {
				label string
				s     *CertSummary
				err   error
				want  FileType
			}{{"in process", inProcess, inProcessErr, tc.inProcess}, {"openssl", openssl, opensslErr, tc.openssl}} {
				if got := side.err == nil; got != (side.want != noAnswer) {
					t.Fatalf("%s: got error %v, want %s", side.label, side.err, side.want)
				}
				if side.err == nil && (side.s.FileType != side.want || side.s.File != path) {
					t.Fatalf("%s: got %q for %q, want %q", side.label, side.s.FileType, side.s.File, side.want)
				}
			}
			if inProcessErr != nil || opensslErr != nil || tc.inProcess != tc.openssl {
				return
			}

			// openssl unpacks a PFX for Go to read the certificate inside.
			if tc.openssl == FileTypePFX && openssl.Fingerprint != fingerprintOf(root.cert) {
				t.Errorf("openssl: got fingerprint %q", openssl.Fingerprint)
			}

			a, b := comparedFields(inProcess), comparedFields(openssl)
			for field := range a {
				want, listed := tc.differ[field]
				got := [2]string{a[field], b[field]}
				switch {
				case listed && got != want:
					t.Errorf("%s: got %q, recorded as %q", field, got, want)
				case !listed && got[0] != got[1]:
					t.Errorf("%s: in process %q, openssl %q", field, got[0], got[1])
				}
			}
		})
	}
}

// Summary answers in process when it can and runs openssl when it must.
func TestSummary_AsksOpenSSLOnlyWhenGoCannotAnswer(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	root := issue(t, "root", nil, issueOptions{ca: true})
	k1, _ := pem.Decode([]byte(secp256k1Cert))
	k1PEM := write(t, dir, "k1.pem", []byte(secp256k1Cert))
	k1DER := write(t, dir, "k1.der", k1.Bytes)

	for _, path := range []string{
		write(t, dir, "root.pem", root.certPEM()),
		write(t, dir, "root.der", root.cert.Raw),
		write(t, dir, "root.key", root.keyPEM(t)),
		write(t, dir, "notes.txt", []byte("notes!")),
		write(t, dir, "octets.crt", []byte{0x04, 1, 'A'}), // DER, but no certificate starts like this
	} {
		rec := &recordingExecutor{}
		if _, err := NewEngine(rec).Summary(ctx, path, ""); err != nil || len(rec.calls) != 0 {
			t.Errorf("%s: %v after %d openssl runs", filepath.Base(path), err, len(rec.calls))
		}
	}

	eng := NewDefaultEngine()
	s, err := eng.Summary(ctx, k1PEM, "")
	if err != nil || s.FileType != FileTypeCert || !strings.HasSuffix(s.Subject, "k1") || s.NotAfter != "Jan 30 22:58:10 2028 GMT" ||
		s.NotBefore != "Dec 26 22:58:10 2026 GMT" || s.Serial != "2F18EC878498B9CDAE5472F0FACD26B420A944D5" || s.Fingerprint != "" {
		t.Errorf("k1.pem: got %+v, %v", s, err)
	}

	// openssl is asked about DER that Go cannot parse, if it is named as a
	// certificate. Whatever neither can read is unknown, and not an error.
	for _, name := range []string{"k1.der", "k1.cer", "k1.crt"} {
		path := write(t, dir, name, k1.Bytes)
		if s, err := eng.Summary(ctx, path, ""); err != nil || s.FileType != FileTypeDER || !strings.HasSuffix(s.Subject, "k1") {
			t.Errorf("%s: got %+v, %v", name, s, err)
		}
	}
	keyBlock, _ := pem.Decode(root.keyPEM(t))
	for name, data := range map[string][]byte{
		"junk.der": []byte("this is not a certificate!"),
		"key.der":  keyBlock.Bytes,
		"k1.bin":   k1.Bytes,
	} {
		if s, err := eng.Summary(ctx, write(t, dir, name, data), ""); err != nil || s.FileType != FileTypeUnknown {
			t.Errorf("%s: got %+v, %v", name, s, err)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := eng.Summary(cancelled, k1DER, ""); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: got %v", err)
	}

	// On an error the type is still reported, for the TUI to offer actions.
	odd := write(t, dir, "odd.pem", []byte(fakeCertPEM))
	if s, err := eng.Summary(ctx, odd, ""); err == nil || s == nil || s.FileType != FileTypeCert || !strings.HasPrefix(err.Error(), "read pem cert: ") {
		t.Errorf("odd.pem: got %+v, %v", s, err)
	}
	if _, err := eng.Summary(ctx, filepath.Join(dir, "missing.pem"), ""); err == nil || !strings.HasPrefix(err.Error(), "detect type: open ") {
		t.Errorf("missing.pem: got %v", err)
	}

	// A .key file is a key by name, even when its certificate is unreadable.
	oddKey := write(t, dir, "odd.key", []byte(fakeCertPEM))
	if s, err := eng.Summary(ctx, oddKey, ""); err != nil || s.FileType != FileTypeKey || s.KeyType != KeyTypePKCS8 {
		t.Errorf("odd.key: got %+v, %v", s, err)
	}
	oddPublic := write(t, dir, "odd-public.key", []byte(fakeCertPEM+"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"))
	if s, err := eng.Summary(ctx, oddPublic, ""); err != nil || s.FileType != FileTypePublicKey || s.PublicKeyAlgorithm != "PEM" {
		t.Errorf("odd-public.key: got %+v, %v", s, err)
	}
}

// comparedFields holds what a summary says that both sides work out for themselves.
// openssl 3.1 and older put spaces around "=" in names, and quotes round a value
// with a comma where newer versions escape the comma.
func comparedFields(s *CertSummary) map[string]string {
	name := strings.NewReplacer(" = ", "=", `"`, "", `\,`, ",")
	return map[string]string{
		"Subject":            name.Replace(s.Subject),
		"Issuer":             name.Replace(s.Issuer),
		"NotBefore":          s.NotBefore,
		"NotAfter":           s.NotAfter,
		"Serial":             s.Serial,
		"KeyType":            string(s.KeyType),
		"PublicKeyAlgorithm": s.PublicKeyAlgorithm,
		"PublicKeyComment":   s.PublicKeyComment,
	}
}
