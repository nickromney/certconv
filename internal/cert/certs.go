package cert

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"slices"
)

// certInput is how openssl is to read one certificate: the certificate itself on
// standard input or, for a DER file, arguments that name it.
type certInput struct {
	args  []string
	files []ExtraFile
}

// onStdin hands openssl one certificate or key, already chosen, so that there is
// no other for it to read.
func onStdin(it pemItem) certInput {
	return certInput{files: []ExtraFile{{Data: it.pem(), Stdin: true}}}
}

// firstCertInput finds the first certificate in a file, for openssl to read.
func firstCertInput(file input) (certInput, error) {
	if ft, err := DetectType(file.path); err == nil && ft == FileTypeDER {
		if err := file.nothingAfterDER(); err != nil {
			return certInput{}, err
		}
		in, err := forOpenSSL(file.path)
		in.args = append(in.args, "-inform", "DER")
		return in, err
	}
	it, err := file.first(itemCert)
	if err != nil {
		return certInput{}, err
	}
	return onStdin(it), nil
}

func firstCertInputAt(path string) (certInput, error) {
	file, err := readInput(path)
	if err != nil {
		return certInput{}, err
	}
	return firstCertInput(file)
}

// nothingAfterDER returns an error if the file goes on after its first DER value,
// as two certificates joined together do: openssl reads the first and says
// nothing. Blank space at the end is no harm.
func (in input) nothingAfterDER() error {
	var first asn1.RawValue
	rest, err := asn1.Unmarshal(in.data, &first)
	if err != nil || len(bytes.Trim(rest, " \t\r\n\x00")) == 0 {
		return nil // openssl reports DER that is not sound
	}
	return fmt.Errorf("%s: there are %d more bytes after the DER certificate or key; a DER file holds only one", in.path, len(rest))
}

// x509 runs "openssl x509" over one certificate.
func (e *Engine) x509(ctx context.Context, in certInput, args ...string) (stdout, stderr []byte, err error) {
	return e.exec.RunWithExtraFiles(ctx, in.files, slices.Concat([]string{"x509"}, in.args, args)...)
}

// x509OnPEM runs "openssl x509" over the first certificate in pemData.
func (e *Engine) x509OnPEM(ctx context.Context, pemData []byte, args ...string) ([]byte, error) {
	it, err := firstItem(pemItems(pemData), itemCert)
	if err != nil {
		return nil, fmt.Errorf("read certificate: %w", err)
	}
	stdout, stderr, err := e.x509(ctx, onStdin(it), args...)
	if err != nil {
		return nil, preferStderr(err, stderr)
	}
	return stdout, nil
}

// LoadedCert is one certificate found in a file. Exactly one of Cert and Err
// is set. DER is set for a certificate crypto/x509 rejects too, so that it can
// still be handed to openssl; it is missing only when the PEM is damaged.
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

// PEMCerts returns every certificate in data, in file order. One that is damaged
// is reported in its place. Anything that is not a certificate is passed over.
func PEMCerts(data []byte) []LoadedCert {
	return loadCerts(pemItems(data))
}

func loadCerts(items []pemItem) []LoadedCert {
	var certs []LoadedCert
	for _, it := range items {
		if it.kind != itemCert && it.kind != itemUnclear {
			continue
		}
		if it.err != nil {
			certs = append(certs, LoadedCert{Err: fmt.Errorf("certificate %d (line %d) is damaged: %w", len(certs)+1, it.line, it.err)})
			continue
		}
		der, _ := CertBlockDER(it.block)
		c := loadDER(der)
		if it.label == "CERTIFICATE" {
			c.Headers = it.block.Headers
		}
		certs = append(certs, c)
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
