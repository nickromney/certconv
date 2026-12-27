package cert

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

var ErrNotRSA = errors.New("not an RSA key/certificate (no modulus)")

// RSAModulus returns the RSA modulus (hex) for a certificate/key file.
// It supports:
// - PEM certs/combined: openssl x509 -modulus
// - DER certs: openssl x509 -inform DER -modulus
// - RSA private keys: openssl rsa -modulus
// - PEM public keys: openssl rsa -pubin -modulus
func (e *Engine) RSAModulus(ctx context.Context, path string) (string, error) {
	ft, err := DetectType(path)
	if err != nil {
		return "", fmt.Errorf("detect type: %w", err)
	}

	args, err := modulusArgs(ft, path)
	if err != nil {
		return "", err
	}
	stdout, stderr, err := e.exec.Run(ctx, args...)
	if err != nil {
		return "", modulusError(err, stderr)
	}

	// For a non-RSA certificate openssl exits 0 and prints a sentence in place
	// of the modulus ("No modulus for this public key type", or "Wrong
	// Algorithm type" from LibreSSL). Only hex is a modulus.
	mod, _ := parseModulus(stdout)
	if !isHex(mod) {
		return "", ErrNotRSA
	}
	return mod, nil
}

// modulusArgs is the openssl command that prints the modulus of a file of type ft.
func modulusArgs(ft FileType, path string) ([]string, error) {
	switch ft {
	case FileTypeCert, FileTypeCombined:
		return []string{"x509", "-in", path, "-noout", "-modulus"}, nil
	case FileTypeDER:
		return []string{"x509", "-in", path, "-inform", "DER", "-noout", "-modulus"}, nil
	case FileTypeKey:
		return []string{"rsa", "-in", path, "-noout", "-modulus"}, nil
	case FileTypePublicKey:
		// Only support PEM public keys here. OpenSSH keys don't have an RSA modulus in this form.
		if !hasPublicKeyMarker(path) {
			return nil, ErrNotRSA
		}
		return []string{"rsa", "-pubin", "-in", path, "-noout", "-modulus"}, nil
	default:
		return nil, fmt.Errorf("unsupported file type: %s", ft)
	}
}

// modulusError maps a failed openssl modulus command onto the error to return.
func modulusError(err error, stderr []byte) error {
	// If the context was cancelled (rapid navigation), bubble that up.
	if errors.Is(err, context.Canceled) {
		return err
	}
	if saysNotRSA(strings.ToLower(string(stderr))) {
		return ErrNotRSA
	}
	return preferStderr(err, stderr)
}

// saysNotRSA reports whether openssl's message, in lower case, means that the
// key is of another type.
func saysNotRSA(lower string) bool {
	return containsAny(lower,
		"non-rsa",
		"not rsa",
		"not an rsa key",
		"expecting an rsa key",
		"can't use -modulus",
		"unknown option -modulus",
	) || strings.Contains(lower, "expecting:") && strings.Contains(lower, "rsa")
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", r) {
			return false
		}
	}
	return true
}

func parseModulus(stdout []byte) (string, bool) {
	s := strings.TrimSpace(string(stdout))
	// Expected: "Modulus=ABCDEF..."
	const pfx = "Modulus="
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, pfx) {
			return strings.TrimSpace(strings.TrimPrefix(line, pfx)), true
		}
	}
	return "", false
}

func ModulusDigestsHex(modulusHex string) (sha256Hex string, md5Hex string) {
	b := []byte(strings.TrimSpace(modulusHex))
	sha := sha256.Sum256(b)
	md := md5.Sum(b)
	return hex.EncodeToString(sha[:]), hex.EncodeToString(md[:])
}
