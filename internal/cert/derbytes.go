package cert

import (
	"context"
	"errors"
	"fmt"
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
		it, err := firstItem(pemItems(pemOut), itemCert)
		if err != nil {
			return nil, fmt.Errorf("read pfx certificates: %w", err)
		}
		return e.itemDER(ctx, it)
	case FileTypeBase64:
		return nonEmptyDER(decodeBase64File(path))
	case FileTypeKey:
		return nonEmptyDER(e.keyDER(ctx, path, keyPassword))
	default:
		if isDER, err := IsDEREncoded(path); err == nil && isDER {
			return readNonEmpty(path)
		}
		return nil, fmt.Errorf("%w for detected type %q (use explicit subcommands)", ErrNoDERForm, ft)
	}
}

func readNonEmpty(path string) ([]byte, error) {
	return nonEmptyDER(ReadInput(path))
}

func nonEmptyDER(b []byte, err error) ([]byte, error) {
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("conversion to DER produced empty output")
	}
	return b, nil
}
