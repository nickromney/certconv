package cert

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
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

	command, kind, err := modulusCommand(ft, path)
	if err != nil {
		return "", err
	}
	in, err := inputOfKind(path, kind)
	if err != nil {
		return "", err
	}
	stdout, stderr, err := e.exec.RunWithExtraFiles(ctx, in.files, slices.Concat(command, in.args, []string{"-noout", "-modulus"})...)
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

// modulusCommand is the openssl command that reads the modulus of a file of type
// ft, and the kind of item it reads.
func modulusCommand(ft FileType, path string) ([]string, itemKind, error) {
	switch ft {
	case FileTypeCert, FileTypeCombined, FileTypeDER:
		return []string{"x509"}, itemCert, nil
	case FileTypeKey:
		return []string{"rsa"}, itemKey, nil
	case FileTypePublicKey:
		// Only support PEM public keys here. OpenSSH keys don't have an RSA modulus in this form.
		if !hasPublicKeyMarker(path) {
			return nil, 0, ErrNotRSA
		}
		return []string{"rsa", "-pubin"}, itemPublicKey, nil
	default:
		return nil, 0, fmt.Errorf("unsupported file type: %s", ft)
	}
}

func inputOfKind(path string, kind itemKind) (certInput, error) {
	if kind == itemCert {
		return firstCertInputAt(path)
	}
	in, err := readInput(path)
	if err != nil {
		return certInput{}, err
	}
	if kind == itemKey {
		return keyInput(in, "")
	}
	it, err := in.first(kind)
	if err != nil {
		return certInput{}, err
	}
	return onStdin(it), nil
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
