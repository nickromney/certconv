package cert

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"os"
)

// viaPEMFile gives fn a private file holding pemData, removed on return.
func viaPEMFile(pemData []byte, fn func(path string) ([]byte, error)) ([]byte, error) {
	return viaTempDir("certconv-*", "certs.pem", func(path string) ([]byte, error) {
		if err := os.WriteFile(path, pemData, 0o600); err != nil {
			return nil, err
		}
		return fn(path)
	})
}

// x509OnPEM runs "openssl x509" over the first certificate in pemData.
func (e *Engine) x509OnPEM(ctx context.Context, pemData []byte, args ...string) ([]byte, error) {
	return viaPEMFile(pemData, func(path string) ([]byte, error) {
		stdout, stderr, err := e.exec.Run(ctx, append([]string{"x509", "-in", path}, args...)...)
		if err != nil {
			return nil, preferStderr(err, stderr)
		}
		return stdout, nil
	})
}

// LoadedCert is one certificate found in a file. Exactly one of Cert and Err
// is set. DER is set either way, so a certificate crypto/x509 rejects can still
// be handed to openssl.
//
// A bad certificate is reported in place, not skipped and not fatal, so each
// reader keeps its own rule: the chain orderer fails on one, the TUI's chain
// summary leaves it out, ParseCertBytes looks only at the first.
type LoadedCert struct {
	DER     []byte
	Headers map[string]string // of the PEM block, usually none
	Cert    *x509.Certificate
	Err     error
}

func loadDER(der []byte) LoadedCert {
	c, err := x509.ParseCertificate(der)
	return LoadedCert{DER: der, Cert: c, Err: err}
}

// PEMCerts returns every certificate block in data (see CertBlockDER), in file
// order. Anything that is not a certificate block is passed over.
func PEMCerts(data []byte) []LoadedCert {
	var certs []LoadedCert
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if der, ok := CertBlockDER(block); ok {
			c := loadDER(der)
			if block.Type == "CERTIFICATE" {
				c.Headers = block.Headers
			}
			certs = append(certs, c)
		}
	}
	return certs
}

// CertsIn is PEMCerts for a file that may instead be one DER certificate: data
// with no PEM certificate is read as DER. It never returns an empty list.
func CertsIn(data []byte) []LoadedCert {
	if certs := PEMCerts(data); len(certs) > 0 {
		return certs
	}
	return []LoadedCert{loadDER(data)}
}
