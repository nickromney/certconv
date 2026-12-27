package cert

import (
	"bufio"
	"context"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// VerifyChain verifies a certificate against a CA bundle.
func (e *Engine) VerifyChain(ctx context.Context, certPath, caPath string) (*VerifyResult, error) {
	var output string
	asked := false
	err := withPEMCopy(certPath, func(certPEM string) error {
		return withPEMCopy(caPath, func(caPEM string) error {
			asked = true
			stdout, stderr, err := e.exec.Run(ctx, "verify", "-CAfile", caPEM, certPEM)
			// openssl names the files it was given.
			output = strings.NewReplacer(certPEM, certPath, caPEM, caPath).Replace(string(stdout) + string(stderr))
			return err
		})
	})
	if !asked {
		return nil, fmt.Errorf("verify certificate: %w", err)
	}

	result := &VerifyResult{
		Output: strings.TrimSpace(output),
	}

	if err == nil && strings.Contains(output, ": OK") {
		result.Valid = true
		return result, nil
	}

	// Build diagnostic details
	var details []string
	if strings.Contains(output, "expired") || strings.Contains(output, "Expire") {
		details = append(details, "Certificate or CA has expired")
	}
	if strings.Contains(output, "unable to get local issuer") {
		details = append(details, "Certificate issuer not found in CA bundle")
	}
	if strings.Contains(output, "self") && strings.Contains(output, "signed") {
		details = append(details, "Certificate is self-signed")
	}
	result.Details = strings.Join(details, "; ")

	return result, nil
}

// withPEMCopy gives fn a path to the certificate at path in PEM: path itself,
// or for DER a temporary copy. "openssl verify" has no option for DER input,
// and LibreSSL's reads only PEM.
func withPEMCopy(path string, fn func(pemPath string) error) error {
	if ft, err := DetectType(path); err != nil || ft != FileTypeDER {
		return fn(path) // openssl reports a file that cannot be read
	}
	der, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	_, err = viaPEMFile(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), func(pemPath string) ([]byte, error) {
		return nil, fn(pemPath)
	})
	return err
}

// MatchKeyToCert checks whether a private key matches a certificate by comparing
// their derived public keys (works for RSA and EC).
//
// keyPassword may be empty. We always provide an explicit -passin argument so
// openssl does not try to prompt interactively in non-TTY contexts.
func (e *Engine) MatchKeyToCert(ctx context.Context, certPath, keyPath string, keyPassword string) (*MatchResult, error) {
	certPub, err := e.certPublicKey(ctx, certPath)
	if err != nil {
		return nil, err
	}
	return e.matchKeyToPublicKey(ctx, certPub, keyPath, keyPassword)
}

// maxKeyCandidates caps how many keys FindMatchingKey asks openssl about, so
// a directory full of keys cannot stall the caller.
const maxKeyCandidates = 10

// FindMatchingKey looks beside the certificate at certPath for the private key
// that belongs to it and returns that key's path, or "" if there is none.
//
// The certificate's own name with a .key or .pem extension is tried first,
// then every other .key and .pem file in the directory in name order. Keys are
// read with an empty password, so an encrypted key never matches, and at most
// maxKeyCandidates PEM private keys are tried. The only errors are a cancelled
// ctx and an unreadable directory.
func (e *Engine) FindMatchingKey(ctx context.Context, certPath string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	entries, err := os.ReadDir(filepath.Dir(certPath))
	if err != nil {
		return "", err
	}

	var certPub []byte
	seen := map[string]bool{}
	attempts := 0
	for _, keyPath := range keyCandidates(certPath, entries) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if seen[keyPath] {
			continue
		}
		seen[keyPath] = true

		if ft, _ := DetectType(keyPath); ft != FileTypeKey && ft != FileTypeCombined {
			continue
		}
		if err := ValidatePEMKey(keyPath); err != nil {
			continue
		}

		if attempts == maxKeyCandidates {
			return "", nil
		}
		attempts++

		// The certificate's public key is read once, however many keys are
		// tried. If it cannot be read, no key can match.
		if certPub == nil {
			if certPub, err = e.certPublicKey(ctx, certPath); err != nil {
				return "", nil
			}
		}
		if r, err := e.matchKeyToPublicKey(ctx, certPub, keyPath, ""); err == nil && r.Match {
			return keyPath, nil
		}
	}
	return "", nil
}

// keyCandidates lists paths that may hold certPath's key, likeliest first.
// It may contain duplicates and files that do not exist.
func keyCandidates(certPath string, entries []os.DirEntry) []string {
	dir := filepath.Dir(certPath)
	base := strings.TrimSuffix(filepath.Base(certPath), filepath.Ext(certPath))
	var candidates []string

	// Preferred sibling names.
	for _, name := range []string{base + ".key", base + ".pem"} {
		if p := filepath.Join(dir, name); p != certPath {
			candidates = append(candidates, p)
		}
	}

	// Then every likely key file in the directory.
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || strings.HasPrefix(name, ".") {
			continue
		}
		if ext := strings.ToLower(filepath.Ext(name)); ext == ".key" || ext == ".pem" {
			candidates = append(candidates, filepath.Join(dir, name))
		}
	}
	return candidates
}

func (e *Engine) certPublicKey(ctx context.Context, certPath string) ([]byte, error) {
	ft, _ := DetectType(certPath)
	args := []string{"x509", "-in", certPath, "-pubkey", "-noout"}
	if ft == FileTypeDER {
		args = []string{"x509", "-in", certPath, "-inform", "DER", "-pubkey", "-noout"}
	}

	certPub, certStderr, err := e.exec.Run(ctx, args...)
	if err != nil {
		msg := strings.TrimSpace(string(certStderr))
		if msg != "" {
			return nil, fmt.Errorf("read certificate public key: %s", msg)
		}
		return nil, fmt.Errorf("read certificate public key: %w", err)
	}
	return certPub, nil
}

func (e *Engine) matchKeyToPublicKey(ctx context.Context, certPub []byte, keyPath, keyPassword string) (*MatchResult, error) {
	keyExtra := []ExtraFile{{Data: []byte(keyPassword)}}
	keyPub, keyStderr, err := e.exec.RunWithExtraFiles(ctx, keyExtra,
		"pkey", "-in", keyPath, "-pubout",
		"-passin", fdArg(0),
	)
	if err != nil {
		msg := strings.TrimSpace(string(keyStderr))
		if msg != "" {
			return nil, fmt.Errorf("read key public key: %s", msg)
		}
		return nil, fmt.Errorf("read key public key: %w", err)
	}

	certNorm := normalizePEMPayload(string(certPub))
	keyNorm := normalizePEMPayload(string(keyPub))
	if certNorm == "" || keyNorm == "" {
		return nil, fmt.Errorf("failed to normalise public keys for comparison")
	}

	return &MatchResult{
		Match: certNorm == keyNorm,
	}, nil
}

func normalizePEMPayload(s string) string {
	var out strings.Builder
	inPayload := false
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "-----BEGIN ") {
			inPayload = true
			continue
		}
		if strings.HasPrefix(line, "-----END ") {
			inPayload = false
			continue
		}
		if !inPayload || line == "" {
			continue
		}
		out.WriteString(line)
	}
	return out.String()
}

// ValidatePEMCert checks that a file is a valid PEM certificate.
func ValidatePEMCert(path string) error {
	found, err := scanFileMarkers(path)
	if err != nil {
		return err
	}
	if !found.cert {
		return fmt.Errorf("not a PEM certificate: %s (expected: -----BEGIN CERTIFICATE-----)", path)
	}
	return nil
}

// ValidatePEMKey checks that a file contains a PEM private key header.
func ValidatePEMKey(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if keyHeaderRE.MatchString(scanner.Text()) {
			return nil
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return fmt.Errorf("not a PEM private key: %s", path)
}
