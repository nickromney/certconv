package cert

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// PFXCertsPEM extracts all certificates from a PFX (including chain when present)
// as PEM bytes. The password may be empty.
func (e *Engine) PFXCertsPEM(ctx context.Context, path string, password string) ([]byte, error) {
	in, err := forOpenSSL(path)
	if err != nil {
		return nil, fmt.Errorf("read pfx certificates: %w", err)
	}
	stdout, stderr, err := e.pfxCertsPEM(ctx, in, password)
	if err != nil {
		return nil, fmt.Errorf("read pfx certificates: %w", pfxReadError(err, stderr))
	}
	return ownCertFirst(stdout), nil
}

func (e *Engine) pfxCertsPEM(ctx context.Context, in certInput, password string) (stdout, stderr []byte, err error) {
	files := append([]ExtraFile{{Data: []byte(password)}}, in.files...)
	return e.runPKCS12WithExtraFiles(ctx, files, slices.Concat([]string{"pkcs12"}, in.args, []string{"-nokeys", "-passin", fdArg(0)})...)
}

var certEnd = []byte("-----END CERTIFICATE-----\n")

// ownCertFirst puts the certificate that belongs to the PFX's private key ahead
// of the CA certificates, which some tools, Windows among them, store before
// it. openssl prints its localKeyID attribute above it.
func ownCertFirst(printed []byte) []byte {
	certs := bytes.SplitAfter(printed, certEnd)
	for i, c := range certs {
		attributes, _, isCert := bytes.Cut(c, []byte("-----BEGIN CERTIFICATE-----"))
		if isCert && bytes.Contains(attributes, []byte("localKeyID")) {
			return slices.Concat(c, bytes.Join(certs[:i], nil), bytes.Join(certs[i+1:], nil))
		}
	}
	return printed
}

// Details returns the full text output of the certificate.
func (e *Engine) Details(ctx context.Context, path string, password string) (*CertDetails, error) {
	ft, err := DetectType(path)
	if err != nil {
		return nil, fmt.Errorf("detect type: %w", err)
	}

	d := &CertDetails{
		File:     path,
		FileType: ft,
	}

	switch ft {
	case FileTypeP7B:
		return e.P7BDetails(ctx, path)
	case FileTypePFX:
		d.PFXCerts, d.RawText, err = e.pfxText(ctx, path, password)
	case FileTypeDER, FileTypeCert, FileTypeCombined:
		d.RawText, err = e.certText(ctx, path)
	case FileTypePublicKey:
		d.RawText, err = e.publicKeyText(ctx, path)
	default:
		err = fmt.Errorf("cannot show full details for file type: %s", ft)
	}
	return d, err
}

// certText returns the first certificate at path as text.
func (e *Engine) certText(ctx context.Context, path string) (string, error) {
	in, err := firstCertInputAt(path)
	if err != nil {
		return "", err
	}
	stdout, stderr, err := e.x509(ctx, in, "-text", "-noout")
	if err != nil {
		return "", preferStderr(err, stderr)
	}
	return string(stdout), nil
}

// pfxText returns the certificates in a PFX, and the first of them as text. The
// certificates are returned even when they cannot be shown as text.
func (e *Engine) pfxText(ctx context.Context, path, password string) (certs []byte, text string, err error) {
	certs, err = e.PFXCertsPEM(ctx, path, password)
	if err != nil {
		return nil, "", err
	}
	stdout, err := e.x509OnPEM(ctx, certs, "-text", "-noout")
	if err != nil {
		return certs, "", err
	}
	return certs, string(stdout), nil
}

// publicKeyText describes an OpenSSH or PEM public key file.
func (e *Engine) publicKeyText(ctx context.Context, path string) (string, error) {
	// Prefer OpenSSH formatting (common: ssh-ed25519 ...).
	if line, err := ReadFirstNonEmptyLine(path); err == nil {
		if pk, err := ParseOpenSSHPublicKeyLine(line); err == nil {
			return openSSHKeyText(pk), nil
		}
	}

	// PEM public key: try to render using openssl.
	if hasPublicKeyMarker(path) {
		it, err := firstItemIn(path, itemPublicKey)
		if err != nil {
			return "", err
		}
		in := onStdin(it)
		stdout, stderr, err := e.exec.RunWithExtraFiles(ctx, in.files, slices.Concat([]string{"pkey", "-pubin"}, in.args, []string{"-text", "-noout"})...)
		if err != nil {
			return "", preferStderr(err, stderr)
		}
		return string(stdout), nil
	}
	return "", fmt.Errorf("unrecognised public key format")
}

func openSSHKeyText(pk *OpenSSHPublicKey) string {
	fp, size, err := openSSHSHA256FingerprintFromBase64(pk.Base64)
	if err != nil {
		fp = "SHA256:<unavailable>"
	}

	var b strings.Builder
	b.WriteString("Public key (OpenSSH)\n\n")
	b.WriteString("Algorithm: " + pk.Algorithm + "\n")
	if strings.TrimSpace(pk.Comment) != "" {
		b.WriteString("Comment: " + pk.Comment + "\n")
	}
	if err == nil {
		b.WriteString("Size: " + strconv.Itoa(size) + " bytes\n")
	}
	b.WriteString("Fingerprint: " + fp + "\n\n")
	b.WriteString("Line:\n" + pk.RawLine + "\n")
	return b.String()
}

// dateLine finds openssl's "notBefore=" or "notAfter=" line, which reads
// "notAfter=Mon DD HH:MM:SS YYYY GMT".
func dateLine(stdout []byte, name string) string {
	for _, line := range strings.Split(string(stdout), "\n") {
		if date, ok := strings.CutPrefix(strings.TrimSpace(line), name+"="); ok {
			return strings.TrimSpace(date)
		}
	}
	return ""
}

// Expiry checks whether a certificate is valid now and stays so for the given
// number of days.
func (e *Engine) Expiry(ctx context.Context, path string, days int) (*ExpiryResult, error) {
	in, err := firstCertInputAt(path)
	if err != nil {
		return nil, fmt.Errorf("read certificate expiry: %w", err)
	}
	stdout, stderr, err := e.x509(ctx, in, "-noout", "-startdate", "-enddate")
	if err != nil {
		return nil, fmt.Errorf("read certificate expiry: %w", preferStderr(err, stderr))
	}
	result := &ExpiryResult{ExpiryDate: dateLine(stdout, "notAfter")}
	notBefore, notAfter := parseOpenSSLDate(dateLine(stdout, "notBefore")), parseOpenSSLDate(result.ExpiryDate)
	if notBefore.IsZero() || notAfter.IsZero() {
		return nil, fmt.Errorf("read certificate expiry: openssl gave no dates that can be read")
	}

	now := time.Now()
	result.NotYetValid = now.Before(notBefore)
	result.Valid = !result.NotYetValid && lasts(notAfter, now, days)
	result.ExpiresAt = notAfter.UTC()
	result.DaysLeft = daysBetween(now, notAfter)
	return result, nil
}

// lasts reports whether a certificate that ends at notAfter is still valid after
// so many days. The dates are compared here because openssl's -checkend goes
// wrong for a window that ends after the year 9999. Whole seconds count, as in
// the certificate, and its last second is still valid.
func lasts(notAfter, now time.Time, days int) bool {
	left := notAfter.Unix() - now.Unix()
	return left >= 0 && int64(days) <= left/(24*60*60)
}
