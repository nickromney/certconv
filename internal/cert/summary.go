package cert

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Summary describes the certificate or key in the file at path. password opens
// a PFX and may be empty.
//
// crypto/x509 answers when it can. openssl is run for the rest: a P7B, and any
// certificate or PFX that Go cannot read. An error from openssl comes with a
// summary holding the file type, where that is known.
func (e *Engine) Summary(ctx context.Context, path string, password string) (*CertSummary, error) {
	if data, err := os.ReadFile(path); err == nil {
		if s, err := summaryInProcess(path, data, password); err == nil {
			return s, nil
		}
	}
	return e.summaryFromOpenSSL(ctx, path, password)
}

// SummaryTrustingName is Summary, except that a .der file is taken to hold a
// certificate even if crypto/x509 finds none in it, so openssl is asked too.
// Summary calls such a file unknown.
func (e *Engine) SummaryTrustingName(ctx context.Context, path string, password string) (*CertSummary, error) {
	s, err := e.Summary(ctx, path, password)
	if err == nil && s.FileType == FileTypeUnknown && extension(path) == ".der" {
		return e.summaryFromOpenSSL(ctx, path, password)
	}
	return s, err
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
		s.KeyType = detectKeyTypeIn(bytes.NewReader(data))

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
		extra := []ExtraFile{{Data: []byte(password)}}
		pemOut, stderr, err := e.runPKCS12WithExtraFiles(ctx, extra,
			"pkcs12", "-in", path, "-nokeys",
			"-passin", fdArg(0),
		)
		if err != nil {
			return s, fmt.Errorf("read pfx: %w", pfxReadError(err, stderr))
		}
		return s, e.describePEM(ctx, s, pemOut)

	case FileTypeDER:
		if err := e.describeFile(ctx, s, path, "-inform", "DER"); err != nil {
			return s, fmt.Errorf("read der cert: %w", err)
		}

	case FileTypeCert, FileTypeCombined:
		if err := e.describeFile(ctx, s, path); err != nil {
			return s, fmt.Errorf("read pem cert: %w", err)
		}

	// These two are for a .key file holding a certificate that crypto/x509
	// rejects. DetectType goes by the name, and openssl is not needed.
	case FileTypeKey:
		s.KeyType = detectKeyType(path)

	case FileTypePublicKey:
		if hasPublicKeyMarker(path) {
			s.PublicKeyAlgorithm = "PEM"
		}
	}
	return s, nil
}

// describePEM fills in s from the first certificate in pemData.
func (e *Engine) describePEM(ctx context.Context, s *CertSummary, pemData []byte) error {
	tmp, err := os.CreateTemp("", "certconv-*.pem")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(pemData); err != nil {
		_ = tmp.Close()
		return err
	}
	_ = tmp.Close()

	if err := e.describeFile(ctx, s, tmp.Name()); err != nil {
		return err
	}
	if c, err := ParseCertBytes(pemData); err == nil {
		EnrichSummary(s, c)
	}
	return nil
}

// describeFile fills in s from what openssl x509 prints about the certificate
// at path.
func (e *Engine) describeFile(ctx context.Context, s *CertSummary, path string, inform ...string) error {
	args := append([]string{"x509", "-in", path}, inform...)
	stdout, _, err := e.exec.Run(ctx, append(args, "-noout", "-subject", "-issuer", "-dates", "-serial")...)
	if err != nil {
		return err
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

// detectKeyType determines key type by scanning PEM headers.
func detectKeyType(path string) KeyType {
	f, err := os.Open(path)
	if err != nil {
		return KeyTypePKCS8
	}
	defer func() { _ = f.Close() }()
	return detectKeyTypeIn(f)
}
