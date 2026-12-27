package cert

import (
	"context"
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
		stdout, _, err := e.exec.Run(ctx, append([]string{"x509", "-in", path}, args...)...)
		return stdout, err
	})
}
