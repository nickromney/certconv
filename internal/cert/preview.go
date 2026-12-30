package cert

import (
	"context"
	"fmt"
)

// CertDER returns the DER bytes for a PEM certificate (or combined PEM containing a cert).
// This is a preview-only helper: it does not write any output files.
func (e *Engine) CertDER(ctx context.Context, pemCertPath string) ([]byte, error) {
	it, err := firstItemIn(pemCertPath, itemCert)
	if err != nil {
		return nil, err
	}
	return e.itemDER(ctx, it)
}

// itemDER returns the DER of one certificate.
func (e *Engine) itemDER(ctx context.Context, it pemItem) ([]byte, error) {
	// Fast path, as in ToDER: a certificate crypto/x509 can parse is already
	// DER inside its PEM block, so no openssl process is needed.
	if der, _ := CertBlockDER(it.block); loadDER(der).Err == nil {
		return der, nil
	}
	stdout, stderr, err := e.x509(ctx, onStdin(it), certDERArgs...)
	if err != nil {
		return nil, fmt.Errorf("convert to DER: %w", preferStderr(err, stderr))
	}
	if len(stdout) == 0 {
		return nil, fmt.Errorf("convert to DER: no output")
	}
	return stdout, nil
}

// PFXBytes returns the PKCS#12/PFX bytes for a PEM cert + key.
// This is a preview-only helper: it does not write any output files.
func (e *Engine) PFXBytes(ctx context.Context, certPath, keyPath, password, caPath string) ([]byte, error) {
	// An encrypted key fails here: the preview has nowhere to ask for its password.
	in, err := readPair(certPath, keyPath, caPath)
	if err != nil {
		return nil, err
	}
	return e.exportPFX(ctx, in, password, "")
}
