package cert

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
)

// Summary describes the certificate or key in the file at path. password opens
// a PFX and may be empty.
//
// crypto/x509 answers when it can. openssl is run for the rest: a P7B, and any
// certificate or PFX that Go cannot read. An error from openssl comes with a
// summary holding the file type, where that is known.
func (e *Engine) Summary(ctx context.Context, path string, password string) (*CertSummary, error) {
	data, err := ReadInput(path)
	if err != nil {
		return e.summaryFromOpenSSL(ctx, path, password)
	}
	s, err := summaryInProcess(path, data, password)
	if err != nil {
		return e.summaryFromOpenSSL(ctx, path, password)
	}
	if s.FileType == FileTypeUnknown && holdsDERCertificate(extension(path), data) {
		// It may be a certificate only openssl can read, or some other DER,
		// such as a private key. That is still an unknown file, not an error.
		if fromOpenSSL, err := e.summaryFromOpenSSL(ctx, path, password); err == nil {
			return fromOpenSSL, nil
		}
		return s, ctx.Err()
	}
	return s, nil
}

var errNeedsOpenSSL = errors.New("only openssl can read this file")

// summaryInProcess summarises data, the contents of the file at path, without
// running openssl. An error means openssl may still have an answer.
func summaryInProcess(path string, data []byte, password string) (*CertSummary, error) {
	s := &CertSummary{
		File:     path,
		FileType: DetectTypeFromNameAndBytes(path, data),
	}

	switch s.FileType {
	case FileTypeP7B:
		return nil, errNeedsOpenSSL

	case FileTypeCert, FileTypeCombined, FileTypeDER:
		c, err := ParseCertBytes(data)
		if err != nil {
			return nil, err
		}
		describeCertificate(s, c)

	case FileTypePFX:
		c, _, err := ParsePFXCertificates(data, password)
		if err != nil {
			return nil, err
		}
		describeCertificate(s, c)

	case FileTypeKey:
		var err error
		if s.KeyType, err = firstKeyType(data); err != nil {
			return nil, err
		}

	case FileTypePublicKey:
		if line, err := ReadFirstNonEmptyLineBytes(data); err == nil {
			if pk, err := ParseOpenSSHPublicKeyLine(line); err == nil {
				s.PublicKeyAlgorithm = pk.Algorithm
				s.PublicKeyComment = pk.Comment
				return s, nil
			}
		}
		s.PublicKeyAlgorithm = describePEMPublicKeyBytes(data)
	}
	return s, nil
}

func describeCertificate(s *CertSummary, c *x509.Certificate) {
	s.Subject = c.Subject.String()
	s.Issuer = c.Issuer.String()
	s.NotBefore = formatOpenSSLDate(c.NotBefore)
	s.NotAfter = formatOpenSSLDate(c.NotAfter)
	s.Serial = strings.ToUpper(c.SerialNumber.Text(16))
	EnrichSummary(s, c)
}

// summaryFromOpenSSL has openssl read the certificate. What EnrichSummary adds
// is missing when crypto/x509 cannot parse the certificate openssl found.
func (e *Engine) summaryFromOpenSSL(ctx context.Context, path string, password string) (*CertSummary, error) {
	ft, err := DetectType(path)
	if err != nil {
		return nil, fmt.Errorf("detect type: %w", err)
	}
	s := &CertSummary{File: path, FileType: ft}
	switch ft {
	case FileTypeP7B:
		return e.P7BSummary(ctx, path)

	case FileTypePFX:
		pemOut, err := e.PFXCertsPEM(ctx, path, password)
		if err != nil {
			return s, err
		}
		return s, e.describePEM(ctx, s, pemOut)

	case FileTypeDER, FileTypeCert, FileTypeCombined:
		in, err := firstCertInputAt(path)
		if err == nil {
			err = e.describeInput(ctx, s, in)
		}
		if err != nil {
			return s, fmt.Errorf("read %s cert: %w", map[bool]string{true: "der", false: "pem"}[ft == FileTypeDER], err)
		}

	// These two are for a .key file holding a certificate that crypto/x509
	// rejects. DetectType goes by the name, and openssl is not needed.
	case FileTypeKey:
		data, err := ReadInput(path)
		if err != nil {
			return s, err
		}
		if s.KeyType, err = firstKeyType(data); err != nil {
			return s, fmt.Errorf("%s: %w", path, err)
		}

	case FileTypePublicKey:
		if hasPublicKeyMarker(path) {
			s.PublicKeyAlgorithm = "PEM"
		}
	}
	return s, nil
}

// describePEM fills in s from the first certificate in pemData.
func (e *Engine) describePEM(ctx context.Context, s *CertSummary, pemData []byte) error {
	it, err := firstItem(pemItems(pemData), itemCert)
	if err != nil {
		return fmt.Errorf("read certificate: %w", err)
	}
	if err := e.describeInput(ctx, s, onStdin(it)); err != nil {
		return err
	}
	if c, err := ParseCertBytes(pemData); err == nil {
		EnrichSummary(s, c)
	}
	return nil
}

// describeInput fills in s from what openssl x509 prints about a certificate.
func (e *Engine) describeInput(ctx context.Context, s *CertSummary, in certInput) error {
	stdout, stderr, err := e.x509(ctx, in, "-noout", "-subject", "-issuer", "-dates", "-serial")
	if err != nil {
		return preferStderr(err, stderr)
	}

	scanner := bufio.NewScanner(bytes.NewReader(stdout))
	for scanner.Scan() {
		name, value, _ := strings.Cut(strings.TrimSpace(scanner.Text()), "=")
		value = strings.TrimSpace(value)
		switch name {
		case "subject":
			s.Subject = value
		case "issuer":
			s.Issuer = value
		case "notBefore":
			s.NotBefore = value
		case "notAfter":
			s.NotAfter = value
		case "serial":
			s.Serial = value
		}
	}
	return nil
}

// firstKeyType names the first private key in data, which is the one that is
// converted. A file without one that certconv can read is a PKCS#8 key by its
// name alone.
func firstKeyType(data []byte) (KeyType, error) {
	it, err := firstItem(pemItems(data), itemKey)
	if errors.Is(err, errNoItem) {
		return KeyTypePKCS8, nil
	}
	if err != nil {
		return "", err
	}
	switch it.label {
	case "RSA PRIVATE KEY":
		return KeyTypeRSA, nil
	case "EC PRIVATE KEY":
		return KeyTypeEC, nil
	case "PRIVATE KEY":
		if name := pkcs8Name(it.block.Bytes); name != "" {
			return KeyType(name), nil
		}
	}
	return KeyTypePKCS8, nil
}
