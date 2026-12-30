package cert

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// ParsePFXCertificates extracts the primary certificate and any additional
// chain certificates from a DER-encoded PKCS#12/PFX container. The primary one
// is the certificate of the private key, and comes first in the list. Some
// tools, Windows among them, store the CA certificates before it.
func ParsePFXCertificates(data []byte, password string) (*x509.Certificate, []*x509.Certificate, error) {
	key, cert, caCerts, err := pkcs12.DecodeChain(data, password)
	if err == nil {
		certs := append([]*x509.Certificate{cert}, caCerts...)
		if i := slices.IndexFunc(certs, func(c *x509.Certificate) bool { return isKeyOf(key, c) }); i != -1 {
			own := certs[i]
			certs = slices.Insert(slices.Delete(certs, i, i+1), 0, own)
		}
		return certs[0], certs, nil
	}

	trustCerts, trustErr := pkcs12.DecodeTrustStore(data, password)
	if trustErr == nil && len(trustCerts) > 0 {
		return trustCerts[0], trustCerts, nil
	}

	return nil, nil, classifyPFXBytesError(err)
}

// isKeyOf reports whether key is the private key of c.
func isKeyOf(key any, c *x509.Certificate) bool {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return false
	}
	pub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	return ok && pub.Equal(c.PublicKey)
}

// CertToDERBytes converts a PEM or combined PEM certificate to DER bytes.
func CertToDERBytes(data []byte) ([]byte, error) {
	c, err := ParseCertBytes(data)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), c.Raw...), nil
}

// CertFromDERBytes converts DER certificate bytes to PEM.
func CertFromDERBytes(data []byte) ([]byte, error) {
	c, err := x509.ParseCertificate(data)
	if err != nil {
		return nil, err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	if len(out) == 0 {
		return nil, fmt.Errorf("failed to encode PEM certificate")
	}
	return out, nil
}

// ReadFirstNonEmptyLineBytes returns the first non-empty trimmed line in a byte
// slice.
func ReadFirstNonEmptyLineBytes(data []byte) (string, error) {
	return firstNonEmptyLine(bytes.NewReader(data), "empty input")
}

// firstNonEmptyLine returns the first non-empty trimmed line read from r, or
// an error saying emptyMsg when there is none.
func firstNonEmptyLine(r io.Reader, emptyMsg string) (string, error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		return line, nil
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", errors.New(emptyMsg)
}

func hasPublicKeyMarkerIn(r io.Reader) bool {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if publicKeyHeaderRE.MatchString(strings.TrimSpace(sc.Text())) {
			return true
		}
	}
	return false
}

// isOpenSSHPublicKeyLine takes the result of reading a first non-empty line
// and reports whether a line was read and it is an OpenSSH public key.
func isOpenSSHPublicKeyLine(line string, err error) bool {
	if err != nil {
		return false
	}
	_, err = ParseOpenSSHPublicKeyLine(line)
	return err == nil
}

// describePEMPublicKeyBytes describes the first PEM public key in data, or
// returns "".
func describePEMPublicKeyBytes(data []byte) string {
	it, err := firstItem(pemItems(data), itemPublicKey)
	if err != nil {
		return ""
	}
	if name := spkiName(it.block.Bytes); name != "" && it.label == "PUBLIC KEY" {
		return name
	}
	pub, err := x509.ParsePKIXPublicKey(it.block.Bytes)
	if it.label == "RSA PUBLIC KEY" {
		pub, err = x509.ParsePKCS1PublicKey(it.block.Bytes)
	}
	if err != nil {
		return ""
	}
	return describePublicKeyValue(pub)
}

func describePublicKeyValue(pub any) string {
	switch v := pub.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", v.N.BitLen())
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ECDSA %s", curveName(v.Curve))
	case ed25519.PublicKey:
		return "Ed25519"
	default:
		return "PEM"
	}
}

func looksLikeBase64Bytes(data []byte) bool {
	content := compactWhitespace(string(data))
	// An empty string decodes cleanly, so it has to be ruled out by hand. PEM
	// needs no such check: '-' is not in the base64 alphabet.
	if content == "" {
		return false
	}
	if _, err := base64.StdEncoding.DecodeString(content); err == nil {
		return true
	}
	if _, err := base64.RawStdEncoding.DecodeString(content); err == nil {
		return true
	}
	return false
}

func compactWhitespace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.IsSpace(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
