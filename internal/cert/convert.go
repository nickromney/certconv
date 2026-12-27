package cert

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ToPFX converts a PEM cert + key to PKCS#12/PFX format.
//
// keyPassword may be empty. We always provide an explicit -passin argument so
// openssl does not try to prompt interactively in non-TTY contexts.
func (e *Engine) ToPFX(ctx context.Context, certPath, keyPath, outputPath, password, caPath, keyPassword string) error {
	if err := ValidatePEMCert(certPath); err != nil {
		return err
	}
	if err := ValidatePEMKey(keyPath); err != nil {
		return err
	}
	if err := ensureNotExists(outputPath); err != nil {
		return err
	}

	tmp, err := e.exportPFX(ctx, certPath, keyPath, outputPath, password, caPath, keyPassword)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp) }()
	return commitTempFile(tmp, outputPath, 0o600)
}

// exportPFX checks that the key belongs to the certificate and builds a PFX
// from the two, with any CA certificates, in a new temp file beside dest. It
// never writes to dest. The caller removes the returned file; on an error
// there is none.
func (e *Engine) exportPFX(ctx context.Context, certPath, keyPath, dest, password, caPath, keyPassword string) (string, error) {
	m, err := e.MatchKeyToCert(ctx, certPath, keyPath, keyPassword)
	if err != nil {
		return "", fmt.Errorf("match check: %w", err)
	}
	if !m.Match {
		return "", fmt.Errorf("private key does NOT match certificate")
	}

	tmp, err := newTempPath(dest)
	if err != nil {
		return "", fmt.Errorf("create PFX temp file: %w", err)
	}

	args := []string{"pkcs12", "-export", "-out", tmp, "-inkey", keyPath, "-in", certPath, "-passin", fdArg(0)}
	if caPath != "" {
		args = append(args, "-certfile", caPath)
	}
	args = append(args, "-passout", fdArg(1))
	secrets := []ExtraFile{{Data: []byte(keyPassword)}, {Data: []byte(password)}}

	if _, stderr, err := e.runPKCS12WithExtraFiles(ctx, secrets, args...); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("create PFX: %w", pfxReadError(err, stderr))
	}
	return tmp, nil
}

// FromPFX extracts cert, key, and optionally CA certs from a PFX file.
func (e *Engine) FromPFX(ctx context.Context, inputPath, outputDir, password string) (*FromPFXResult, error) {
	// Reading the certificate is also the check that the file is a PFX this
	// password opens: openssl decrypts the whole file whatever it is asked to
	// print. The certificate is taken from stdout so that nothing is created
	// until the file is known to be good.
	extra := []ExtraFile{{Data: []byte(password)}}
	pfx := &pfxReader{engine: e} // three runs over the same file
	certPEM, stderr, err := pfx.run(ctx, extra,
		"pkcs12", "-in", inputPath, "-clcerts", "-nokeys",
		"-passin", fdArg(0),
	)
	if err != nil {
		return nil, extractionError(pfxReadError(err, stderr))
	}

	// This directory will contain a private key. Prefer a restrictive default.
	if err := os.MkdirAll(outputDir, 0o700); err != nil {
		return nil, fmt.Errorf("create output directory: %w", err)
	}

	base := strings.TrimSuffix(filepath.Base(inputPath), filepath.Ext(inputPath))
	result := &FromPFXResult{
		CertFile: filepath.Join(outputDir, base+".crt"),
		KeyFile:  filepath.Join(outputDir, base+".key"),
	}
	// Never overwrite existing outputs.
	if err := ensureNotExists(result.CertFile); err != nil {
		return nil, err
	}
	if err := ensureNotExists(result.KeyFile); err != nil {
		return nil, err
	}

	passArgs := []string{"-passin", fdArg(0)}

	// Stage the certificate read above.
	tmpCert, err := newTempPath(result.CertFile)
	if err != nil {
		return nil, fmt.Errorf("create temp cert file: %w", err)
	}
	defer func() { _ = os.Remove(tmpCert) }()
	if err := fillTempFile(tmpCert, certPEM); err != nil {
		return nil, fmt.Errorf("extract certificate: %w", err)
	}
	// Extract private key
	tmpKey, err := newTempPath(result.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("create temp key file: %w", err)
	}
	defer func() { _ = os.Remove(tmpKey) }()
	keyArgs := append([]string{"pkcs12", "-in", inputPath, "-nocerts", "-nodes"}, passArgs...)
	keyArgs = append(keyArgs, "-out", tmpKey)
	if _, _, err := pfx.run(ctx, extra, keyArgs...); err != nil {
		return nil, fmt.Errorf("extract private key: %w", err)
	}
	outputs := []stagedOutput{
		{tmpCert, result.CertFile, 0o644},
		{tmpKey, result.KeyFile, 0o600},
	}

	// Extract CA certs
	caFile := filepath.Join(outputDir, base+"-ca.crt")
	tmpCA, err := newTempPath(caFile)
	if err != nil {
		return nil, fmt.Errorf("create temp CA file: %w", err)
	}
	defer func() { _ = os.Remove(tmpCA) }()
	caArgs := append([]string{"pkcs12", "-in", inputPath, "-cacerts", "-nokeys"}, passArgs...)
	caArgs = append(caArgs, "-out", tmpCA)
	_, _, _ = pfx.run(ctx, extra, caArgs...) // CA certs are optional

	// Publish the CA file only if openssl wrote a certificate into it.
	if content, err := os.ReadFile(tmpCA); err == nil && strings.Contains(string(content), "BEGIN CERTIFICATE") {
		outputs = append(outputs, stagedOutput{tmpCA, caFile, 0o644})
		result.CAFile = caFile
	}

	if err := commitStagedOutputs(outputs); err != nil {
		return nil, err
	}
	return result, nil
}

// extractionError words a pfxReadError result for someone extracting a PFX.
func extractionError(perr error) error {
	switch {
	case IsPFXIncorrectPassword(perr):
		return fmt.Errorf("invalid PFX or wrong password: incorrect password")
	case errors.Is(perr, ErrPFXNotPKCS12):
		return fmt.Errorf("file is not a valid PKCS#12/PFX file")
	case errors.Is(perr, ErrPFXLegacyUnsupported):
		return fmt.Errorf("cannot read PFX: uses legacy encryption unsupported by OpenSSL (try enabling the legacy provider)")
	default:
		return fmt.Errorf("invalid PFX: %s", strings.TrimSpace(perr.Error()))
	}
}

// ToDER converts a PEM file to DER format.
//
// keyPassword is used only when isKey is true. We always pass -passin so openssl
// does not prompt in non-interactive contexts.
func (e *Engine) ToDER(ctx context.Context, inputPath, outputPath string, isKey bool, keyPassword string) error {
	if err := ensureNotExists(outputPath); err != nil {
		return err
	}

	tmp, err := newTempPath(outputPath)
	if err != nil {
		return fmt.Errorf("create temp output: %w", err)
	}
	defer func() { _ = os.Remove(tmp) }()

	if isKey {
		if err := ValidatePEMKey(inputPath); err != nil {
			return err
		}
		// Use openssl pkey for broad key-type support (RSA/EC/PKCS8).
		extra := []ExtraFile{{Data: []byte(keyPassword)}}
		_, stderr, err := e.exec.RunWithExtraFiles(ctx, extra,
			"pkey", "-in", inputPath, "-inform", "PEM",
			"-passin", fdArg(0),
			"-out", tmp, "-outform", "DER",
		)
		if err != nil {
			return fmt.Errorf("convert key to DER: %w", preferStderr(err, stderr))
		}
		if err := commitTempFile(tmp, outputPath, 0o600); err != nil {
			return err
		}
	} else {
		if err := ValidatePEMCert(inputPath); err != nil {
			return err
		}
		// Fast path: convert in-process. crypto/x509 is stricter than openssl,
		// so certificates it rejects fall back to "openssl x509" below; a
		// missing openssl only matters for those exotic certificates.
		if pgErr := convertCertFilePureGo(inputPath, tmp, CertToDERBytes); pgErr != nil {
			_, stderr, err := e.exec.Run(ctx, append(certPEMToDERArgs(inputPath), "-out", tmp)...)
			if err != nil {
				return fmt.Errorf("convert cert to DER: %w", preferStderr(err, stderr))
			}
		}
		if err := commitTempFile(tmp, outputPath, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// FromDER converts a DER file to PEM format.
//
// keyPassword is used only when isKey is true. We always pass -passin so openssl
// does not prompt in non-interactive contexts.
func (e *Engine) FromDER(ctx context.Context, inputPath, outputPath string, isKey bool, keyPassword string) error {
	isDER, err := IsDEREncoded(inputPath)
	if err != nil {
		return fmt.Errorf("check DER encoding: %w", err)
	}
	if !isDER {
		return fmt.Errorf("file may not be DER encoded (doesn't start with ASN.1 SEQUENCE tag)")
	}

	if err := ensureNotExists(outputPath); err != nil {
		return err
	}
	tmp, err := newTempPath(outputPath)
	if err != nil {
		return fmt.Errorf("create temp output: %w", err)
	}
	defer func() { _ = os.Remove(tmp) }()

	if isKey {
		// Use openssl pkey for broad key-type support (RSA/EC/PKCS8).
		extra := []ExtraFile{{Data: []byte(keyPassword)}}
		_, stderr, err := e.exec.RunWithExtraFiles(ctx, extra,
			"pkey", "-in", inputPath, "-inform", "DER",
			"-passin", fdArg(0),
			"-out", tmp, "-outform", "PEM",
		)
		if err != nil {
			return fmt.Errorf(
				"convert DER to key PEM: %w (try without --key if this is a certificate)",
				preferStderr(err, stderr),
			)
		}
		if err := commitTempFile(tmp, outputPath, 0o600); err != nil {
			return err
		}
	} else {
		// Fast path mirrors ToDER: in-process first, openssl for certificates
		// crypto/x509 cannot parse.
		if pgErr := convertCertFilePureGo(inputPath, tmp, CertFromDERBytes); pgErr != nil {
			_, stderr, err := e.exec.Run(ctx, "x509", "-in", inputPath, "-inform", "DER", "-out", tmp, "-outform", "PEM")
			if err != nil {
				return fmt.Errorf(
					"convert DER to cert PEM: %w (try with --key if this is a private key)",
					preferStderr(err, stderr),
				)
			}
		}
		if err := commitTempFile(tmp, outputPath, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// convertCertFilePureGo reads inputPath, applies transform (PEM->DER or
// DER->PEM), and writes the result to tmp for the caller to commit.
func convertCertFilePureGo(inputPath, tmp string, transform func([]byte) ([]byte, error)) error {
	data, err := os.ReadFile(inputPath)
	if err != nil {
		return err
	}
	out, err := transform(data)
	if err != nil {
		return err
	}
	return fillTempFile(tmp, out)
}

// fillTempFile writes data to a temp file its caller made with newTempPath.
func fillTempFile(tmp string, data []byte) error {
	return os.WriteFile(tmp, data, 0o600)
}

// ToBase64 encodes a file to raw base64 (no line breaks).
func (e *Engine) ToBase64(_ context.Context, inputPath, outputPath string) error {
	data, err := os.ReadFile(inputPath)
	if err != nil {
		return fmt.Errorf("read input: %w", err)
	}
	encoded := base64.StdEncoding.EncodeToString(data)
	// Base64 output may contain private key material (e.g. PFX/KEY). Prefer a
	// conservative default.
	if err := writeFileExclusive(outputPath, []byte(encoded), 0o600); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

// FromBase64 decodes a base64-encoded file.
func (e *Engine) FromBase64(_ context.Context, inputPath, outputPath string) error {
	data, err := os.ReadFile(inputPath)
	if err != nil {
		return fmt.Errorf("read input: %w", err)
	}

	content := strings.TrimSpace(string(data))

	if strings.Contains(content, "-----BEGIN") {
		return fmt.Errorf("file appears to be PEM format, not raw Base64 (PEM files are already text - no decoding needed)")
	}

	decoded, err := base64.StdEncoding.DecodeString(content)
	if err != nil {
		// Try RawStdEncoding (no padding)
		decoded, err = base64.RawStdEncoding.DecodeString(content)
		if err != nil {
			return fmt.Errorf("base64 decoding failed: file may contain invalid Base64 characters")
		}
	}

	// Decoded output may be a private key, so default to restrictive perms.
	if err := writeFileExclusive(outputPath, decoded, 0o600); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

// CombinePEM combines a cert, key, and optional CA into a single PEM file.
//
// keyPassword may be empty; it is used only for the match-check (to avoid openssl
// prompting for encrypted keys in non-interactive contexts).
func (e *Engine) CombinePEM(ctx context.Context, certPath, keyPath, outputPath, caPath, keyPassword string) error {
	if err := ValidatePEMCert(certPath); err != nil {
		return err
	}
	if err := ValidatePEMKey(keyPath); err != nil {
		return err
	}

	m, err := e.MatchKeyToCert(ctx, certPath, keyPath, keyPassword)
	if err != nil {
		return fmt.Errorf("match check: %w", err)
	}
	if !m.Match {
		return fmt.Errorf("private key does NOT match certificate")
	}

	certData, err := os.ReadFile(certPath)
	if err != nil {
		return fmt.Errorf("read cert: %w", err)
	}
	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		return fmt.Errorf("read key: %w", err)
	}

	// Each part must end its last line, or the next BEGIN marker is unreadable.
	combined := withTrailingNewline(certData)
	combined = append(combined, keyData...)

	if caPath != "" {
		caData, err := os.ReadFile(caPath)
		if err != nil {
			return fmt.Errorf("read CA: %w", err)
		}
		combined = append(withTrailingNewline(combined), caData...)
	}

	if err := writeFileExclusive(outputPath, combined, 0o600); err != nil {
		return fmt.Errorf("write combined PEM: %w", err)
	}
	return nil
}
