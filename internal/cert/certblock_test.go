package cert

import (
	"bytes"
	"context"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// openssl reads three PEM labels as a certificate: CERTIFICATE, the older
// X509 CERTIFICATE, and TRUSTED CERTIFICATE (a certificate followed by trust
// settings). The in-process readers must agree with it.

func trustedBlock(t *testing.T, der []byte) []byte {
	t.Helper()
	// Trust settings as openssl writes them: a second DER value after the
	// certificate. Here: SEQUENCE { SEQUENCE { OID serverAuth } }.
	aux := []byte{0x30, 0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01}
	return pem.EncodeToMemory(&pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: append(append([]byte{}, der...), aux...)})
}

func TestCertBlockDER(t *testing.T) {
	c := makeCert(t, nil)

	for _, label := range []string{"CERTIFICATE", "X509 CERTIFICATE"} {
		der, ok := CertBlockDER(&pem.Block{Type: label, Bytes: c.Raw})
		if !ok || !bytes.Equal(der, c.Raw) {
			t.Errorf("%s: ok=%v, bytes equal=%v", label, ok, bytes.Equal(der, c.Raw))
		}
	}

	block, _ := pem.Decode(trustedBlock(t, c.Raw))
	der, ok := CertBlockDER(block)
	if !ok || !bytes.Equal(der, c.Raw) {
		t.Errorf("TRUSTED CERTIFICATE: ok=%v, want the certificate without its trust settings", ok)
	}

	for _, label := range []string{"PRIVATE KEY", "CERTIFICATE REQUEST", "X509 CRL", "certificate", ""} {
		if _, ok := CertBlockDER(&pem.Block{Type: label, Bytes: c.Raw}); ok {
			t.Errorf("%q must not be read as a certificate", label)
		}
	}

	// A trusted block whose first value is cut short is not a certificate.
	for _, bad := range [][]byte{nil, {0x30}, {0x30, 0x82, 0x01}, c.Raw[:len(c.Raw)-1], {0x02, 0x01, 0x00}} {
		if _, ok := CertBlockDER(&pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: bad}); ok {
			t.Errorf("truncated trusted block %x accepted", bad)
		}
	}
}

func TestEveryReaderAcceptsTheLabelsOpenSSLAccepts(t *testing.T) {
	first := makeCert(t, nil)
	second := makeCert(t, nil)
	plainSecond := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: second.Raw})

	inputs := map[string][]byte{
		"TRUSTED CERTIFICATE": trustedBlock(t, first.Raw),
		"X509 CERTIFICATE":    pem.EncodeToMemory(&pem.Block{Type: "X509 CERTIFICATE", Bytes: first.Raw}),
	}
	for label, firstPEM := range inputs {
		t.Run(label, func(t *testing.T) {
			data := append(append([]byte{}, firstPEM...), plainSecond...)

			// The first certificate wins, as it does for openssl: not the
			// plain block that follows it.
			got, err := ParseCertBytes(data)
			if err != nil {
				t.Fatalf("ParseCertBytes: %v", err)
			}
			if !bytes.Equal(got.Raw, first.Raw) {
				t.Fatalf("ParseCertBytes returned the second certificate")
			}

			certs := PEMCerts(data)
			if len(certs) != 2 || !bytes.Equal(certs[0].DER, first.Raw) || certs[0].Err != nil {
				t.Fatalf("PEMCerts found %d certificates", len(certs))
			}

			// What is written back out is a plain certificate, so every
			// reader of the ordered chain can parse it.
			_, ordered, err := OrderChainFromPEM(data)
			if err != nil {
				t.Fatalf("OrderChainFromPEM: %v", err)
			}
			if n := bytes.Count(ordered, []byte("-----BEGIN CERTIFICATE-----")); n != 2 {
				t.Fatalf("ordered chain has %d plain certificate blocks, want 2", n)
			}
		})
	}
}

// The trust-settings fixture above is hand-built. This checks the reader
// against a block openssl itself wrote, and against openssl's own reading.
func TestTrustedCertificateAgreesWithOpenSSL(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not found")
	}
	c := makeCert(t, nil)
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain.pem")
	trusted := filepath.Join(dir, "trusted.pem")
	if err := os.WriteFile(plain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if out, err := exec.CommandContext(ctx, openssl, "x509", "-in", plain, "-trustout", "-addtrust", "serverAuth", "-setalias", "t", "-out", trusted).CombinedOutput(); err != nil {
		t.Skipf("openssl cannot write a trusted certificate here: %v: %s", err, out)
	}
	data, err := os.ReadFile(trusted)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte("BEGIN TRUSTED CERTIFICATE")) {
		t.Skipf("openssl did not write a TRUSTED CERTIFICATE block")
	}

	got, err := ParseCertBytes(data)
	if err != nil {
		t.Fatalf("ParseCertBytes on openssl's trusted block: %v", err)
	}
	if !bytes.Equal(got.Raw, c.Raw) {
		t.Fatalf("in-process reading of openssl's trusted block is not the original certificate")
	}
	// openssl reads the same block as the same certificate. Fingerprints are
	// compared because `openssl x509 -outform DER` on a trusted certificate
	// does not write the plain certificate back.
	out, err := exec.CommandContext(ctx, openssl, "x509", "-in", trusted, "-noout", "-fingerprint", "-sha256").Output()
	if err != nil {
		t.Fatalf("openssl x509 -fingerprint: %v", err)
	}
	want := strings.ToUpper(strings.ReplaceAll(FormatCertFingerprint(got), ":", ""))
	if have := strings.ToUpper(strings.ReplaceAll(string(out), ":", "")); !strings.Contains(have, want) || want == "" {
		t.Fatalf("openssl fingerprint %q does not contain %q", out, want)
	}
}

// The in-process readers drop a trusted certificate's trust settings. The
// openssl fallback (for certificates crypto/x509 rejects) must write the
// same bytes, or the two routes to DER disagree for that label.
func TestOpenSSLDERFallbackDropsTrustSettings(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not found")
	}
	c := makeCert(t, nil)
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain.pem")
	trusted := filepath.Join(dir, "trusted.pem")
	if err := os.WriteFile(plain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if out, err := exec.CommandContext(ctx, openssl, "x509", "-in", plain, "-trustout",
		"-addtrust", "serverAuth", "-addreject", "emailProtection", "-setalias", "t", "-out", trusted).CombinedOutput(); err != nil {
		t.Skipf("openssl cannot write a trusted certificate here: %v: %s", err, out)
	}

	for name, in := range map[string]string{"trusted": trusted, "plain": plain} {
		out := filepath.Join(dir, name+".der")
		args := slices.Concat([]string{"x509", "-in", in}, certDERArgs, []string{"-out", out})
		if msg, err := exec.CommandContext(ctx, openssl, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s: openssl %v: %v: %s", name, args, err, msg)
		}
		got, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, c.Raw) {
			t.Errorf("%s: openssl wrote %d bytes, want the %d-byte certificate alone", name, len(got), len(c.Raw))
		}
	}
}

func TestABadCertificateIsReportedInPlace(t *testing.T) {
	good := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: makeCert(t, nil).Raw})
	bad := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0x03, 2, 1, 1}})
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("ignored")})
	data := append(append(append([]byte{}, good...), key...), bad...)

	certs := PEMCerts(data)
	if len(certs) != 2 {
		t.Fatalf("PEMCerts found %d certificates, want 2 (the key is not one)", len(certs))
	}
	if certs[0].Err != nil || certs[0].Cert == nil {
		t.Fatalf("the good certificate: %+v", certs[0])
	}
	if certs[1].Err == nil || certs[1].Cert != nil || !bytes.Equal(certs[1].DER, []byte{0x30, 0x03, 2, 1, 1}) {
		t.Fatalf("the bad certificate should keep its bytes and its error: %+v", certs[1])
	}

	// Each reader's own rule.
	if _, _, err := OrderChainFromPEM(data); err == nil {
		t.Fatal("the chain orderer should refuse a chain with an unreadable certificate")
	}
	if c, err := ParseCertBytes(data); err != nil || !bytes.Equal(c.Raw, certs[0].DER) {
		t.Fatalf("ParseCertBytes should return the first certificate: %v", err)
	}
}

func TestCertificatesAfterADamagedOneAreStillListed(t *testing.T) {
	good := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: makeCert(t, nil).Raw})
	certs := PEMCerts(append(damaged(good), good...))
	if len(certs) != 2 || certs[0].Err == nil || certs[1].Err != nil {
		t.Errorf("got %+v", certs)
	}
}

func TestCertsInReadsDERAndNeverReturnsNothing(t *testing.T) {
	der := makeCert(t, nil).Raw
	if certs := CertsIn(der); len(certs) != 1 || certs[0].Err != nil {
		t.Fatalf("one DER certificate: %+v", certs)
	}
	if len(PEMCerts(der)) != 0 {
		t.Fatal("PEMCerts should not read DER")
	}
	if _, _, err := OrderChainFromPEM(der); err == nil {
		t.Fatal("the chain orderer reads PEM only")
	}
	for _, data := range [][]byte{nil, []byte("hello")} {
		certs := CertsIn(data)
		if len(certs) != 1 || certs[0].Err == nil {
			t.Fatalf("CertsIn(%q) = %+v, want one entry with an error", data, certs)
		}
	}
}
