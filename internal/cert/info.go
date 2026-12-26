package cert

import (
	"context"
	"fmt"
	"os"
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

	var stdout []byte

	switch ft {
	case FileTypeP7B:
		return e.P7BDetails(ctx, path)

	case FileTypePFX:
		extra := []ExtraFile{{Data: []byte(password)}}
		pemOut, stderr, err := e.runPKCS12WithExtraFiles(ctx, extra,
			"pkcs12", "-in", path, "-nokeys",
			"-passin", fdArg(0),
		)
		if err != nil {
			return d, fmt.Errorf("read pfx: %w", pfxReadError(err, stderr))
		}
		d.PFXCerts = pemOut
		tmp, err := os.CreateTemp("", "certconv-*.pem")
		if err != nil {
			return d, err
		}
		defer func() { _ = os.Remove(tmp.Name()) }()
		if _, err := tmp.Write(pemOut); err != nil {
			_ = tmp.Close()
			return d, err
		}
		_ = tmp.Close()
		stdout, _, err = e.exec.Run(ctx, "x509", "-in", tmp.Name(), "-text", "-noout")
		if err != nil {
			return d, err
		}

	case FileTypeDER:
		stdout, _, err = e.exec.Run(ctx, "x509", "-in", path, "-inform", "DER", "-text", "-noout")
		if err != nil {
			return d, err
		}

	case FileTypeCert, FileTypeCombined:
		stdout, _, err = e.exec.Run(ctx, "x509", "-in", path, "-text", "-noout")
		if err != nil {
			return d, err
		}

	case FileTypePublicKey:
		// Prefer OpenSSH formatting (common: ssh-ed25519 ...).
		line, lerr := ReadFirstNonEmptyLine(path)
		if lerr == nil {
			if pk, pkErr := ParseOpenSSHPublicKeyLine(line); pkErr == nil {
				fp, sz, fpErr := openSSHSHA256FingerprintFromBase64(pk.Base64)
				if fpErr != nil {
					fp = "SHA256:<unavailable>"
				}

				var b strings.Builder
				b.WriteString("Public key (OpenSSH)\n\n")
				b.WriteString("Algorithm: " + pk.Algorithm + "\n")
				if strings.TrimSpace(pk.Comment) != "" {
					b.WriteString("Comment: " + pk.Comment + "\n")
				}
				if fpErr == nil {
					b.WriteString("Size: " + strconv.Itoa(sz) + " bytes\n")
				}
				b.WriteString("Fingerprint: " + fp + "\n\n")
				b.WriteString("Line:\n" + pk.RawLine + "\n")
				d.RawText = b.String()
				return d, nil
			}
		}

		// PEM public key: try to render using openssl.
		if hasPublicKeyMarker(path) {
			stdout, _, err = e.exec.Run(ctx, "pkey", "-pubin", "-in", path, "-text", "-noout")
			if err != nil {
				return d, err
			}
			d.RawText = string(stdout)
			return d, nil
		}

		return d, fmt.Errorf("unrecognised public key format")

	default:
		return d, fmt.Errorf("cannot show full details for file type: %s", ft)
	}

	d.RawText = string(stdout)
	return d, nil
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

	stdout, _, err := e.exec.Run(ctx, args...)
	date, printed := notAfterLine(stdout)
	if err != nil && !printed {
		return nil, fmt.Errorf("read certificate expiry: %w", err)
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
