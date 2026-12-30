package cert

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// ToPFX converts a PEM cert + key to PKCS#12/PFX format.
//
// keyPassword may be empty. We always provide an explicit -passin argument so
// openssl does not try to prompt interactively in non-TTY contexts.
func (e *Engine) ToPFX(ctx context.Context, certPath, keyPath, outputPath, password, caPath, keyPassword string) error {
	in, err := readPair(certPath, keyPath, caPath)
	if err != nil {
		return err
	}
	if err := ensureNotExists(outputPath); err != nil {
		return err
	}
	if err := checkExportPassword(password); err != nil {
		return err
	}

	pfx, err := e.exportPFX(ctx, in, password, keyPassword)
	if err != nil {
		return err
	}
	return writeAtomically(outputPath, pfx, 0o600)
}

// maxPasswordBytes is the longest password openssl reads whole.
const maxPasswordBytes = 1023

// checkExportPassword refuses a password that openssl would cut short, since
// the PFX would then be protected by less than the caller asked for. Opening a
// file needs no such check: a password cut short does not open it.
func checkExportPassword(password string) error {
	if strings.ContainsAny(password, "\n\x00") {
		return errors.New("the export password has more than one line: openssl would use only the first")
	}
	if len(password) > maxPasswordBytes {
		return fmt.Errorf("the export password is longer than %d bytes: openssl would use only the start of it", maxPasswordBytes)
	}
	return nil
}

// Openssl prints whatever may hold a private key to stdout, and certconv writes
// the file. If openssl wrote it, stopping certconv while openssl runs would
// leave the key behind in a temp file.

// exportPFX checks that the key belongs to the certificate and builds a PFX
// from the two, with any CA certificates. It writes no file.
func (e *Engine) exportPFX(ctx context.Context, in pair, password, keyPassword string) ([]byte, error) {
	if err := e.checkMatch(ctx, in, keyPassword); err != nil {
		return nil, err
	}
	// Every certificate in these files goes into the PFX.
	certs, err := e.everyCert(ctx, in.cert)
	if err != nil {
		return nil, err
	}
	if in.ca.path != "" {
		cas, err := e.everyCert(ctx, in.ca)
		if err != nil {
			return nil, fmt.Errorf("CA file: %w", err)
		}
		certs = append(certs, cas...)
	}
	// With no -inkey and no -in, openssl reads both from standard input, the key
	// first.
	files := []ExtraFile{{Data: []byte(keyPassword)}, {Data: []byte(password)}, {Data: slices.Concat(in.keyItem.pem(), joinItems(certs)), Stdin: true}}
	args := []string{"pkcs12", "-export", "-passin", fdArg(0), "-passout", fdArg(1)}

	pfx, stderr, err := e.runPKCS12WithExtraFiles(ctx, files, args...)
	if err != nil {
		return nil, fmt.Errorf("create PFX: %w", pfxReadError(err, stderr))
	}
	if len(pfx) == 0 {
		return nil, fmt.Errorf("create PFX: %w", ErrEmptyOutput)
	}
	// A safeguard, whatever the reason: none may be missing.
	written, stderr, err := e.pfxCertsPEM(ctx, certInput{files: []ExtraFile{{Data: pfx, Stdin: true}}}, password)
	if err != nil {
		return nil, fmt.Errorf("check the new PFX: %w", pfxReadError(err, stderr))
	}
	return pfx, sameCount(written, len(certs))
}

// sameCount returns an error unless there are want certificates in pemData.
func sameCount(pemData []byte, want int) error {
	if got := countKinds(pemItems(pemData), itemCert); got != want {
		return fmt.Errorf("the input has %d certificates and the output would have %d; nothing was written", want, got)
	}
	return nil
}

// pair is a certificate and a key to put together, with any CA certificates. Each
// file is read once, so that what was checked is what goes into the output.
type pair struct {
	cert, key, ca input
	keyItem       pemItem // the first private key in key
}

// readPair reads the files and checks that the first two hold a certificate and
// a private key. caPath may be empty.
func readPair(certPath, keyPath, caPath string) (in pair, err error) {
	if in.cert, err = readInput(certPath); err != nil {
		return in, err
	}
	if _, err = in.cert.first(itemCert); err != nil {
		return in, err
	}
	if in.key, err = readInput(keyPath); err != nil {
		return in, err
	}
	if in.keyItem, err = in.key.first(itemKey); err != nil {
		return in, err
	}
	if caPath != "" {
		if in.ca, err = readInput(caPath); err != nil {
			return in, fmt.Errorf("CA file: %w", err)
		}
	}
	return in, nil
}

func (e *Engine) checkMatch(ctx context.Context, in pair, keyPassword string) error {
	m, err := e.match(ctx, in.cert, in.key, keyPassword)
	if err != nil {
		return fmt.Errorf("match check: %w", err)
	}
	if !m.Match {
		return fmt.Errorf("private key does NOT match certificate")
	}
	return nil
}

// everyCert returns all the certificates in a PEM file. If any of them is not
// sound it fails: openssl would leave that one out.
func (e *Engine) everyCert(ctx context.Context, file input) ([]pemItem, error) {
	if _, err := file.first(itemCert); err != nil {
		return nil, err
	}
	return e.soundCerts(ctx, file.path, pemItems(file.data))
}

// soundCerts returns the certificates among items, the contents of path. One
// that crypto/x509 rejects may still be good, so openssl is asked about it.
func (e *Engine) soundCerts(ctx context.Context, path string, items []pemItem) ([]pemItem, error) {
	certs, err := itemsOf(items, itemCert)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for i, it := range certs {
		if der, _ := CertBlockDER(it.block); loadDER(der).Err == nil {
			continue
		}
		if _, stderr, err := e.x509(ctx, onStdin(it), "-noout"); err != nil {
			return nil, fmt.Errorf("%s: certificate %d (line %d) is damaged: %w", path, i+1, it.line, preferStderr(err, stderr))
		}
	}
	return certs, nil
}

// FromPFX extracts cert, key, and optionally CA certs from a PFX file.
func (e *Engine) FromPFX(ctx context.Context, inputPath, outputDir, password string) (*FromPFXResult, error) {
	// Reading the certificate is also the check that the file is a PFX this
	// password opens: openssl decrypts the whole file whatever it is asked to
	// print. The certificate is taken from stdout so that nothing is created
	// until the file is known to be good.
	in, err := forOpenSSL(inputPath)
	if err != nil {
		return nil, fmt.Errorf("read PFX: %w", err)
	}
	extra := append([]ExtraFile{{Data: []byte(password)}}, in.files...)
	pfx := &pfxReader{engine: e} // three runs over the same file
	run := func(flags ...string) (stdout, stderr []byte, err error) {
		return pfx.run(ctx, extra, slices.Concat([]string{"pkcs12"}, in.args, flags, []string{"-passin", fdArg(0)})...)
	}
	certPEM, stderr, err := run("-clcerts", "-nokeys")
	if err != nil {
		return nil, extractionError(pfxReadError(err, stderr))
	}
	if len(bytes.TrimSpace(certPEM)) == 0 {
		return nil, fmt.Errorf("no certificate in the PFX is marked as belonging to a private key: %w", ErrEmptyOutput)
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

	keyPEM, _, err := run("-nocerts", "-nodes")
	if err != nil {
		return nil, fmt.Errorf("extract private key: %w", err)
	}
	// Not every PFX holds CA certificates. openssl then succeeds and prints
	// none, so a failure is not that, and would lose them without a word.
	caPEM, stderr, err := run("-cacerts", "-nokeys")
	if err != nil {
		return nil, fmt.Errorf("extract CA certificates: %w", preferStderr(err, stderr))
	}

	files := []outputFile{
		{result.CertFile, certPEM, 0o644},
		{result.KeyFile, keyPEM, 0o600},
	}
	if bytes.Contains(caPEM, []byte("BEGIN CERTIFICATE")) {
		result.CAFile = filepath.Join(outputDir, base+"-ca.crt")
		files = append(files, outputFile{result.CAFile, caPEM, 0o644})
	}
	if err := writeTogether(files); err != nil {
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

	if isKey {
		der, err := e.keyDER(ctx, inputPath, keyPassword)
		if err != nil {
			return err
		}
		if err := writeAtomically(outputPath, der, 0o600); err != nil {
			return err
		}
	} else {
		tmp, err := newTempPath(outputPath)
		if err != nil {
			return fmt.Errorf("create temp output: %w", err)
		}
		defer func() { _ = os.Remove(tmp) }()
		file, err := readInput(inputPath)
		if err != nil {
			return err
		}
		if _, err := file.first(itemCert); err != nil {
			return err
		}
		// Fast path: convert in-process. crypto/x509 is stricter than openssl,
		// so certificates it rejects fall back to "openssl x509" below; a
		// missing openssl only matters for those exotic certificates.
		if pgErr := convertCertPureGo(file.data, tmp, CertToDERBytes); pgErr != nil {
			in, err := firstCertInput(file)
			if err != nil {
				return err
			}
			_, stderr, err := e.x509(ctx, in, slices.Concat(certDERArgs, []string{"-out", tmp})...)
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

// keyDER returns the DER form of the private key in the PEM file at path. The
// result is not encrypted, whatever the file is.
func (e *Engine) keyDER(ctx context.Context, path, keyPassword string) ([]byte, error) {
	file, err := readInput(path)
	if err != nil {
		return nil, err
	}
	if _, err := file.first(itemKey); err != nil {
		return nil, err
	}
	// Use openssl pkey for broad key-type support (RSA/EC/PKCS8).
	der, stderr, err := e.pkey(ctx, file, keyPassword, "-outform", "DER")
	if err != nil {
		return nil, fmt.Errorf("convert key to DER: %w", preferStderr(err, stderr))
	}
	return der, nil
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

	file, err := readInput(inputPath)
	if err != nil {
		return err
	}
	if err := file.nothingAfterDER(); err != nil {
		return err
	}
	in, err := forOpenSSL(inputPath)
	if err != nil {
		return err
	}

	if isKey {
		// Use openssl pkey for broad key-type support (RSA/EC/PKCS8).
		extra := append([]ExtraFile{{Data: []byte(keyPassword)}}, in.files...)
		keyPEM, stderr, err := e.exec.RunWithExtraFiles(ctx, extra, slices.Concat(
			[]string{"pkey"}, in.args, []string{"-inform", "DER", "-passin", fdArg(0), "-outform", "PEM"})...,
		)
		if err != nil {
			return fmt.Errorf(
				"convert DER to key PEM: %w (try without --key if this is a certificate)",
				preferStderr(err, stderr),
			)
		}
		if err := writeAtomically(outputPath, keyPEM, 0o600); err != nil {
			return err
		}
	} else {
		tmp, err := newTempPath(outputPath)
		if err != nil {
			return fmt.Errorf("create temp output: %w", err)
		}
		defer func() { _ = os.Remove(tmp) }()
		// Fast path mirrors ToDER: in-process first, openssl for certificates
		// crypto/x509 cannot parse.
		if pgErr := convertCertPureGo(file.data, tmp, CertFromDERBytes); pgErr != nil {
			_, stderr, err := e.x509(ctx, in, "-inform", "DER", "-out", tmp, "-outform", "PEM")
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

// convertCertPureGo applies transform (PEM->DER or DER->PEM) to data and writes
// the result to tmp for the caller to commit.
func convertCertPureGo(data []byte, tmp string, transform func([]byte) ([]byte, error)) error {
	out, err := transform(data)
	if err != nil {
		return err
	}
	return fillTempFile(tmp, out)
}

// writeAtomically writes data to a temp file beside dest and publishes it as
// dest when it is complete.
func writeAtomically(dest string, data []byte, perm os.FileMode) error {
	return writeTogether([]outputFile{{dest, data, perm}})
}

// outputFile is a file for writeTogether to create.
type outputFile struct {
	path string
	data []byte
	perm os.FileMode
}

// writeTogether creates all of files or, if any of them fails, none.
func writeTogether(files []outputFile) error {
	var staged []stagedOutput
	defer func() {
		for _, output := range staged {
			_ = os.Remove(output.tmp)
		}
	}()
	for _, file := range files {
		tmp, err := newTempPath(file.path)
		if err != nil {
			return fmt.Errorf("create temp output: %w", err)
		}
		staged = append(staged, stagedOutput{tmp, file.path, file.perm})
		if err := fillTempFile(tmp, file.data); err != nil {
			return fmt.Errorf("write %s: %w", file.path, err)
		}
	}
	return commitStagedOutputs(staged)
}

// fillTempFile writes data to a temp file its caller made with newTempPath.
func fillTempFile(tmp string, data []byte) error {
	return os.WriteFile(tmp, data, 0o600)
}

// ToBase64 encodes a file to raw base64 (no line breaks).
func (e *Engine) ToBase64(_ context.Context, inputPath, outputPath string) error {
	data, err := ReadInput(inputPath)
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
	decoded, err := decodeBase64File(inputPath)
	if err != nil {
		return err
	}
	if len(decoded) == 0 {
		return fmt.Errorf("base64 decoding: %w", ErrEmptyOutput)
	}

	// Decoded output may be a private key, so default to restrictive perms.
	if err := writeFileExclusive(outputPath, decoded, 0o600); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

func decodeBase64File(path string) ([]byte, error) {
	data, err := ReadInput(path)
	if err != nil {
		return nil, fmt.Errorf("read input: %w", err)
	}

	content := strings.TrimSpace(string(data))

	if strings.Contains(content, "-----BEGIN") {
		return nil, fmt.Errorf("file appears to be PEM format, not raw Base64 (PEM files are already text - no decoding needed)")
	}

	decoded, err := base64.StdEncoding.DecodeString(content)
	if err != nil {
		// Try RawStdEncoding (no padding)
		decoded, err = base64.RawStdEncoding.DecodeString(content)
		if err != nil {
			return nil, fmt.Errorf("base64 decoding failed: file may contain invalid Base64 characters")
		}
	}
	return decoded, nil
}

// CombinePEM combines a cert, key, and optional CA into a single PEM file.
//
// Every certificate in the three files is copied, in order, and of the private
// keys only the first in the key file. That is the one the caller chose and the
// one compared with the certificate. Other blocks and text around the blocks are
// not copied, since they can hold anything.
//
// keyPassword may be empty; it is used only for the match-check (to avoid openssl
// prompting for encrypted keys in non-interactive contexts).
func (e *Engine) CombinePEM(ctx context.Context, certPath, keyPath, outputPath, caPath, keyPassword string) error {
	in, err := readPair(certPath, keyPath, caPath)
	if err != nil {
		return err
	}
	if err := e.checkMatch(ctx, in, keyPassword); err != nil {
		return err
	}

	combined, err := e.blocksToCombine(ctx, in.cert, 0)
	if err != nil {
		return err
	}
	fromKeyFile, err := e.blocksToCombine(ctx, in.key, in.keyItem.line)
	if err != nil {
		return err
	}
	combined = append(combined, fromKeyFile...)
	if caPath != "" {
		if _, err := in.ca.first(itemCert); err != nil {
			return fmt.Errorf("CA file: %w", err)
		}
		fromCAFile, err := e.blocksToCombine(ctx, in.ca, 0)
		if err != nil {
			return fmt.Errorf("CA file: %w", err)
		}
		combined = append(combined, fromCAFile...)
	}

	read := 0
	for _, file := range []input{in.cert, in.key, in.ca} {
		read += countKinds(pemItems(file.data), itemCert)
	}
	if err := sameCount(combined, read); err != nil {
		return err
	}
	if err := writeFileExclusive(outputPath, combined, 0o600); err != nil {
		return fmt.Errorf("write combined PEM: %w", err)
	}
	return nil
}

// blocksToCombine returns the certificates in a file as PEM, and the private key
// that starts at keyLine. It leaves out everything else: a label does not prove
// that there is no secret below it.
func (e *Engine) blocksToCombine(ctx context.Context, file input, keyLine int) ([]byte, error) {
	items := pemItems(file.data)
	if _, err := e.soundCerts(ctx, file.path, items); err != nil {
		return nil, err
	}
	return joinItems(slices.DeleteFunc(items, func(it pemItem) bool {
		return it.kind != itemCert && (it.kind != itemKey || it.line != keyLine)
	})), nil
}
