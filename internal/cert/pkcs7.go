package cert

import (
	"bytes"
	"context"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// FromP7BResult holds the output paths from a P7B extraction.
type FromP7BResult struct {
	CertFiles []string `json:"cert_files"`
}

// p7bCertsPEM returns the certificates in a P7B file as PEM.
func (e *Engine) p7bCertsPEM(ctx context.Context, path string) ([]byte, error) {
	in, err := forOpenSSL(path)
	if err != nil {
		return nil, fmt.Errorf("read p7b: %w", err)
	}
	args := slices.Concat([]string{"pkcs7", "-print_certs"}, in.args)
	// openssl pkcs7 assumes PEM. A file that cannot be read is left for openssl
	// to report.
	if isDER, err := IsDEREncoded(path); err == nil && isDER {
		args = append(args, "-inform", "DER")
	}
	stdout, stderr, err := e.exec.RunWithExtraFiles(ctx, in.files, args...)
	if err != nil {
		return nil, fmt.Errorf("read p7b: %w", preferStderr(err, stderr))
	}
	return stdout, nil
}

// P7BSummary extracts the first certificate from a P7B file and returns
// a CertSummary for it.
func (e *Engine) P7BSummary(ctx context.Context, path string) (*CertSummary, error) {
	stdout, err := e.p7bCertsPEM(ctx, path)
	if err != nil {
		return nil, err
	}

	s := &CertSummary{
		File:     path,
		FileType: FileTypeP7B,
	}

	return s, e.describePEM(ctx, s, stdout)
}

// P7BDetails returns the full text details of the first certificate in a P7B.
func (e *Engine) P7BDetails(ctx context.Context, path string) (*CertDetails, error) {
	stdout, err := e.p7bCertsPEM(ctx, path)
	if err != nil {
		return nil, err
	}

	textOut, err := e.x509OnPEM(ctx, stdout, "-text", "-noout")
	if err != nil {
		return nil, err
	}

	return &CertDetails{
		File:     path,
		FileType: FileTypeP7B,
		RawText:  string(textOut),
	}, nil
}

// FromP7B extracts all certificates from a P7B file to individual PEM files.
func (e *Engine) FromP7B(ctx context.Context, path, outDir string) (*FromP7BResult, error) {
	stdout, err := e.p7bCertsPEM(ctx, path)
	if err != nil {
		return nil, err
	}

	certs := PEMCerts(stdout)
	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificates found in P7B file")
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, fmt.Errorf("create output dir: %w", err)
	}

	base := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	result := &FromP7BResult{}
	var files []outputFile

	for i, c := range certs {
		var buf bytes.Buffer
		if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.DER}); err != nil {
			return nil, fmt.Errorf("encode cert %d: %w", i, err)
		}

		name := fmt.Sprintf("%s-%d.pem", base, i)
		dest := filepath.Join(outDir, name)
		dest = NextAvailablePath(dest)

		files = append(files, outputFile{dest, buf.Bytes(), 0o644})
		result.CertFiles = append(result.CertFiles, dest)
	}

	if err := writeTogether(files); err != nil {
		return nil, err
	}
	return result, nil
}
