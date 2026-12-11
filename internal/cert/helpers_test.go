package cert

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"testing"
)

func encodeBase64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// modulusHex is the certificate's RSA modulus as openssl prints it.
func modulusHex(t *testing.T, c *x509.Certificate) string {
	t.Helper()
	pub, ok := c.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("not an RSA certificate: %T", c.PublicKey)
	}
	return fmt.Sprintf("%X", pub.N)
}
