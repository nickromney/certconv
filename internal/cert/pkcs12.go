package cert

import (
	"context"
	"strings"
)

// runPKCS12WithExtraFiles runs "openssl pkcs12 ..." and transparently retries
// with -legacy when OpenSSL 3 fails to load older (legacy) PKCS#12 ciphers.
// args must start with "pkcs12" and must not already ask for -legacy.
func (e *Engine) runPKCS12WithExtraFiles(ctx context.Context, files []ExtraFile, args ...string) (stdout, stderr []byte, err error) {
	return (&pfxReader{engine: e}).run(ctx, files, args...)
}

// pfxReader runs "openssl pkcs12" several times over one PFX file with one
// password. Once OpenSSL has shown that the file needs the legacy provider,
// later runs ask for it straight away instead of failing first.
type pfxReader struct {
	engine *Engine
	legacy bool
}

func (r *pfxReader) run(ctx context.Context, files []ExtraFile, args ...string) (stdout, stderr []byte, err error) {
	legacyArgs := append([]string{"pkcs12", "-legacy"}, args[1:]...)
	if r.legacy {
		return r.engine.exec.RunWithExtraFiles(ctx, files, legacyArgs...)
	}
	stdout, stderr, err = r.engine.exec.RunWithExtraFiles(ctx, files, args...)
	// Only retry when OpenSSL indicates a provider/cipher fetch failure.
	if err == nil || !isPKCS12LegacyProviderError(stderr) {
		return stdout, stderr, err
	}
	stdout, stderr, err = r.engine.exec.RunWithExtraFiles(ctx, files, legacyArgs...)
	r.legacy = err == nil
	return stdout, stderr, err
}

func isPKCS12LegacyProviderError(stderr []byte) bool {
	// Example OpenSSL 3 failure for older PKCS#12:
	// ... inner_evp_generic_fetch:unsupported
	// ... digital envelope routines:inner_evp_generic_fetch:unsup
	// OpenSSL truncates the reason in some builds; "unsup" matches both.
	return strings.Contains(strings.ToLower(string(stderr)), "inner_evp_generic_fetch:unsup")
}
