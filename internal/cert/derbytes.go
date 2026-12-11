package cert

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrNoDERForm means DERBytes has no DER form for a file of that type.
var ErrNoDERForm = errors.New("quick DER conversion not supported")

// DERBytes returns the DER form of the file at path, whatever kind of file it
// is: a PEM certificate or private key is converted, a PFX gives its first
// certificate, Base64 is decoded, and DER is returned as it is. Nothing is
// written beside the input.
//
// password opens a PFX and keyPassword an encrypted private key; either may be
// empty. A type with no DER form is an ErrNoDERForm.
func (e *Engine) DERBytes(ctx context.Context, path, password, keyPassword string) ([]byte, error) {
	ft, err := DetectType(path)
	if err != nil {
		return nil, fmt.Errorf("detect type: %w", err)
	}

	switch ft {
	case FileTypeCert, FileTypeCombined:
		return e.CertDER(ctx, path)
	case FileTypeDER:
		return readNonEmpty(path)
	case FileTypePFX:
		pemOut, err := e.PFXCertsPEM(ctx, path, password)
		if err != nil {
			return nil, err
		}
		return viaTempDir("certconv-quick-pfx-*", "from-pfx.pem", func(pemPath string) ([]byte, error) {
			if err := os.WriteFile(pemPath, pemOut, 0o600); err != nil {
				return nil, err
			}
			return e.CertDER(ctx, pemPath)
		})
	case FileTypeBase64:
		return viaTempDir("certconv-quick-der-*", "decoded.der", func(out string) ([]byte, error) {
			if err := e.FromBase64(ctx, path, out); err != nil {
				return nil, err
			}
			return readNonEmpty(out)
		})
	case FileTypeKey:
		return viaTempDir("certconv-quick-der-*", "key.der", func(out string) ([]byte, error) {
			if err := e.ToDER(ctx, path, out, true, keyPassword); err != nil {
				return nil, err
			}
			return readNonEmpty(out)
		})
	default:
		if isDER, err := IsDEREncoded(path); err == nil && isDER {
			return readNonEmpty(path)
		}
		return nil, fmt.Errorf("%w for detected type %q (use explicit subcommands)", ErrNoDERForm, ft)
	}
}

func readNonEmpty(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("conversion to DER produced empty output")
	}
	return b, nil
}

// viaTempDir gives fn a file path inside a private directory that is removed,
// with whatever fn left in it, before viaTempDir returns.
func viaTempDir(pattern, name string, fn func(path string) ([]byte, error)) ([]byte, error) {
	dir, err := os.MkdirTemp("", pattern)
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	return fn(filepath.Join(dir, name))
}
