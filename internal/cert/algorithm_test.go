package cert

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

// The certificates in testdata/pqc were made with OpenSSL 3.5. The ML-DSA one
// signed itself and the ML-KEM one, and the SLH-DSA one signed itself.
func TestSummary_NamesPostQuantumAlgorithms(t *testing.T) {
	for _, tc := range []struct{ file, key, signature string }{
		{"ml-dsa-65.pem", "ML-DSA-65", "ML-DSA-65"},
		{"slh-dsa-sha2-128s.pem", "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s"},
		{"ml-kem-768.pem", "ML-KEM-768", "ML-DSA-65"},
	} {
		data, err := os.ReadFile(filepath.Join("testdata", "pqc", tc.file))
		if err != nil {
			t.Fatal(err)
		}
		s, err := summaryInProcess(tc.file, data, "")
		if err != nil {
			t.Fatal(err)
		}
		if s.PublicKeyInfo != tc.key || s.SignatureAlgorithm != tc.signature {
			t.Errorf("%s: got key %q, signature %q", tc.file, s.PublicKeyInfo, s.SignatureAlgorithm)
		}

		c, err := ParseCertBytes(data)
		if err != nil {
			t.Fatal(err)
		}
		public := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: c.RawSubjectPublicKeyInfo})
		if s, err := summaryInProcess("key.pub", public, ""); err != nil || s.PublicKeyAlgorithm != tc.key {
			t.Errorf("%s public key: got %+v, %v", tc.file, s, err)
		}
	}
}

func TestSummary_NamesPostQuantumPrivateKeys(t *testing.T) {
	key := func(blockType string, oid ...int) []byte {
		der, err := asn1.Marshal(struct {
			Version    int
			Algorithm  pkix.AlgorithmIdentifier
			PrivateKey []byte
		}{0, pkix.AlgorithmIdentifier{Algorithm: oid}, []byte("no key here")})
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	}
	mlKEM := key("PRIVATE KEY", 2, 16, 840, 1, 101, 3, 4, 4, 3)
	for _, tc := range []struct {
		label string
		data  []byte
		want  KeyType
	}{
		{"ML-KEM", mlKEM, "ML-KEM-1024"},
		{"after another block", append(key("EC PARAMETERS", 1, 2, 3), mlKEM...), "ML-KEM-1024"},
		{"after an RSA key", append(key("RSA PRIVATE KEY", 1, 2, 3), mlKEM...), KeyTypeRSA},
		{"after an EC key", append(append(key("EC PARAMETERS", 1, 2, 3), key("EC PRIVATE KEY", 1, 2, 3)...), mlKEM...), KeyTypeEC},
		{"before an RSA key", append(bytes.Clone(mlKEM), key("RSA PRIVATE KEY", 1, 2, 3)...), "ML-KEM-1024"},
		{"PKCS#8 before an RSA key", append(key("PRIVATE KEY", 1, 2, 840, 10045, 2, 1), key("RSA PRIVATE KEY", 1, 2, 3)...), KeyTypePKCS8},
		{"PKCS#8 before an EC key", append(key("PRIVATE KEY", 1, 2, 840, 113549, 1, 1, 1), key("EC PRIVATE KEY", 1, 2, 3)...), KeyTypePKCS8},
		{"after an OpenSSH key", append(key("OPENSSH PRIVATE KEY", 1, 2, 3), key("EC PRIVATE KEY", 1, 2, 3)...), KeyTypeEC},
		{"ML-KEM after an OpenSSH key", append(key("OPENSSH PRIVATE KEY", 1, 2, 3), mlKEM...), "ML-KEM-1024"},
		{"after an encrypted key", append(key("ENCRYPTED PRIVATE KEY", 1, 2, 3), mlKEM...), KeyTypePKCS8},
		{"RSA-PSS", key("PRIVATE KEY", 1, 2, 840, 113549, 1, 1, 10), "RSASSA-PSS"},
		{"RSA", key("PRIVATE KEY", 1, 2, 840, 113549, 1, 1, 1), KeyTypePKCS8},
		{"encrypted", key("ENCRYPTED PRIVATE KEY", 2, 16, 840, 1, 101, 3, 4, 4, 3), KeyTypePKCS8},
	} {
		if s, err := summaryInProcess("a.key", tc.data, ""); err != nil || s.KeyType != tc.want {
			t.Errorf("%s: got %+v, %v; want %q", tc.label, s, err, tc.want)
		}
	}
}

// A certificate with an algorithm nobody here knows shows its identifier.
func TestAlgorithmNames_UnknownIsShownAsItsIdentifier(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "pqc", "slh-dsa-sha2-128s.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	known, err := asn1.Marshal(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20})
	if err != nil {
		t.Fatal(err)
	}
	unknown := append(bytes.Clone(known[:len(known)-1]), 99)
	c, err := x509.ParseCertificate(bytes.ReplaceAll(block.Bytes, known, unknown))
	if err != nil {
		t.Fatal(err)
	}
	const want = "2.16.840.1.101.3.4.3.99"
	if s, k := SignatureAlgorithmName(c), PublicKeyAlgorithmName(c); s != want || k != want {
		t.Errorf("got signature %q, key %q", s, k)
	}
	empty := &x509.Certificate{}
	if s, k := SignatureAlgorithmName(empty), PublicKeyAlgorithmName(empty); s != "unknown" || k != "unknown" {
		t.Errorf("empty certificate: got signature %q, key %q", s, k)
	}
}
