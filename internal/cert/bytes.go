package cert

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// ParsePFXCertificates extracts the primary certificate and any additional
// chain certificates from a DER-encoded PKCS#12/PFX container.
func ParsePFXCertificates(data []byte, password string) (*x509.Certificate, []*x509.Certificate, error) {
	_, cert, caCerts, err := pkcs12.DecodeChain(data, password)
	if err == nil {
		certs := append([]*x509.Certificate{cert}, caCerts...)
		return cert, certs, nil
	}

	trustCerts, trustErr := pkcs12.DecodeTrustStore(data, password)
	if trustErr == nil && len(trustCerts) > 0 {
		return trustCerts[0], trustCerts, nil
	}

	return nil, nil, classifyPFXBytesError(err)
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

// detectKeyTypeIn determines key type by scanning PEM headers.
func detectKeyTypeIn(r io.Reader) KeyType {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if strings.Contains(line, "RSA PRIVATE KEY") {
			return KeyTypeRSA
		}
		if strings.Contains(line, "EC PRIVATE KEY") {
			return KeyTypeEC
		}
	}
	return KeyTypePKCS8
}

func describePEMPublicKeyBytes(data []byte) string {
	rest := data
	for {
		block, r := pem.Decode(rest)
		if block == nil {
			return ""
		}
		rest = r
		switch block.Type {
		case "PUBLIC KEY":
			if name := spkiName(block.Bytes); name != "" {
				return name
			}
			pub, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				continue
			}
			return describePublicKeyValue(pub)
		case "RSA PUBLIC KEY":
			pub, err := x509.ParsePKCS1PublicKey(block.Bytes)
			if err != nil {
				continue
			}
			return describePublicKeyValue(pub)
		}
	}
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
