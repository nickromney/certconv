package cert

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// PFXCertsPEM extracts all certificates from a PFX (including chain when present)
// as PEM bytes. The password may be empty.
func (e *Engine) PFXCertsPEM(ctx context.Context, path string, password string) ([]byte, error) {
	extra := []ExtraFile{{Data: []byte(password)}}
	stdout, stderr, err := e.runPKCS12WithExtraFiles(ctx, extra,
		"pkcs12", "-in", path, "-nokeys",
		"-passin", fdArg(0),
	)
	if err != nil {
		return nil, fmt.Errorf("read pfx certificates: %w", pfxReadError(err, stderr))
	}
	return stdout, nil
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
	case FileTypeDER:
		d.RawText, err = e.opensslText(ctx, "x509", "-in", path, "-inform", "DER", "-text", "-noout")
	case FileTypeCert, FileTypeCombined:
		d.RawText, err = e.opensslText(ctx, "x509", "-in", path, "-text", "-noout")
	case FileTypePublicKey:
		d.RawText, err = e.publicKeyText(ctx, path)
	default:
		err = fmt.Errorf("cannot show full details for file type: %s", ft)
	}
	return d, err
}

// opensslText runs an openssl command and returns what it printed.
func (e *Engine) opensslText(ctx context.Context, args ...string) (string, error) {
	stdout, stderr, err := e.exec.Run(ctx, args...)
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
		return e.opensslText(ctx, "pkey", "-pubin", "-in", path, "-text", "-noout")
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

// notAfterLine finds openssl's "notAfter=Mon DD HH:MM:SS YYYY GMT" line.
func notAfterLine(stdout []byte) (date string, ok bool) {
	for _, line := range strings.Split(string(stdout), "\n") {
		if date, ok := strings.CutPrefix(strings.TrimSpace(line), "notAfter="); ok {
			return strings.TrimSpace(date), true
		}
	}
	return "", false
}

// Expiry checks whether a certificate expires within the given number of days.
func (e *Engine) Expiry(ctx context.Context, path string, days int) (*ExpiryResult, error) {
	ft, err := DetectType(path)
	if err != nil {
		return nil, fmt.Errorf("detect type: %w", err)
	}

	result := &ExpiryResult{}

	// One openssl run answers both questions: -enddate prints the date and
	// -checkend sets the exit status. It exits non-zero both when the
	// certificate expires inside the window and when it cannot be read; only
	// the second prints no date.
	args := []string{"x509", "-in", path}
	if ft == FileTypeDER {
		args = append(args, "-inform", "DER")
	}
	args = append(args, "-noout", "-enddate", "-checkend", strconv.Itoa(days*86400))

	stdout, stderr, err := e.exec.Run(ctx, args...)
	date, printed := notAfterLine(stdout)
	if err != nil && !printed {
		return nil, fmt.Errorf("read certificate expiry: %w", preferStderr(err, stderr))
	}
	result.ExpiryDate = date
	result.Valid = err == nil

	// An unparseable date leaves ExpiresAt zero and DaysLeft 0.
	if t := parseOpenSSLDate(result.ExpiryDate); !t.IsZero() {
		result.ExpiresAt = t.UTC()
		result.DaysLeft = daysBetween(time.Now(), t)
	}
	return result, nil
}
