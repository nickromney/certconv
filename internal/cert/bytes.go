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
	"path/filepath"
	"strings"
	"time"
	"unicode"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// DetectTypeFromNameAndBytes determines the file type from a filename hint and
// in-memory contents. It is the byte-slice counterpart to DetectType.
func DetectTypeFromNameAndBytes(name string, data []byte) FileType {
	ext := strings.ToLower(filepath.Ext(name))

	switch ext {
	case ".pfx", ".p12":
		return FileTypePFX
	case ".pub":
		return FileTypePublicKey
	case ".b64", ".base64":
		return FileTypeBase64
	case ".p7b", ".p7c":
		return FileTypeP7B
	}

	hasCert, hasKey := scanPEMMarkersBytes(data)
	if hasCert && hasKey {
		return FileTypeCombined
	}
	if hasCert {
		return FileTypeCert
	}
	if hasKey {
		return FileTypeKey
	}
	if hasPublicKeyMarkerIn(bytes.NewReader(data)) || isOpenSSHPublicKeyLine(ReadFirstNonEmptyLineBytes(data)) {
		return FileTypePublicKey
	}
	if ext == ".key" {
		// Same fallback as DetectType: trust the extension when the content
		// has no marker we recognise (OpenSSH or otherwise unusual keys).
		return FileTypeKey
	}
	if _, err := x509.ParseCertificate(data); err == nil {
		return FileTypeDER
	}
	if looksLikeBase64Bytes(data) {
		return FileTypeBase64
	}
	return FileTypeUnknown
}

// SummaryFromBytesWithPassword returns a pure-Go summary for browser and API
// use, including password-protected PFX/P12 containers.
func SummaryFromBytesWithPassword(name string, data []byte, password string) (*CertSummary, error) {
	ft := DetectTypeFromNameAndBytes(name, data)
	s := &CertSummary{
		File:     name,
		FileType: ft,
	}

	switch ft {
	case FileTypeCert, FileTypeCombined, FileTypeDER:
		c, err := ParseCertBytes(data)
		if err != nil {
			return s, err
		}
		populateSummaryFromCertificate(s, c)
		return s, nil

	case FileTypePFX:
		c, _, err := ParsePFXCertificates(data, password)
		if err != nil {
			return s, err
		}
		populateSummaryFromCertificate(s, c)
		return s, nil

	case FileTypeKey:
		s.KeyType = detectKeyTypeIn(bytes.NewReader(data))
		return s, nil

	case FileTypePublicKey:
		line, err := ReadFirstNonEmptyLineBytes(data)
		if err == nil {
			if pk, pkErr := ParseOpenSSHPublicKeyLine(line); pkErr == nil {
				s.PublicKeyAlgorithm = pk.Algorithm
				s.PublicKeyComment = pk.Comment
				return s, nil
			}
		}
		if algo := describePEMPublicKeyBytes(data); algo != "" {
			s.PublicKeyAlgorithm = algo
		}
		return s, nil

	default:
		return s, nil
	}
}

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

func populateSummaryFromCertificate(s *CertSummary, c *x509.Certificate) {
	s.Subject = c.Subject.String()
	s.Issuer = c.Issuer.String()
	s.NotBefore = c.NotBefore.UTC().Format(time.RFC3339)
	s.NotAfter = c.NotAfter.UTC().Format(time.RFC3339)
	s.Serial = strings.ToUpper(c.SerialNumber.Text(16))
	EnrichSummary(s, c)
}

func scanPEMMarkersBytes(data []byte) (hasCert, hasKey bool) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.Contains(line, "BEGIN CERTIFICATE") {
			hasCert = true
		}
		if keyHeaderRE.MatchString(line) {
			hasKey = true
		}
		if hasCert && hasKey {
			return hasCert, hasKey
		}
	}
	return hasCert, hasKey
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
