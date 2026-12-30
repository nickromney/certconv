package cert

import (
	"bytes"
	"cmp"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// VerifyChain verifies the first certificate at certPath against the
// certificates at caPath, and trusts no others.
func (e *Engine) VerifyChain(ctx context.Context, certPath, caPath string) (*VerifyResult, error) {
	certFile, err := readInput(certPath)
	if err != nil {
		return nil, fmt.Errorf("verify certificate: %w", err)
	}
	certs, err := certsAsPEM(certFile, true)
	if err != nil {
		return nil, fmt.Errorf("verify certificate: %w", err)
	}
	caFile, err := readInput(caPath)
	if err != nil {
		return nil, fmt.Errorf("verify certificate: CA file: %w", err)
	}
	cas, err := certsAsPEM(caFile, false)
	if err != nil {
		return nil, fmt.Errorf("verify certificate: CA file: %w", err)
	}
	var stdout, stderr []byte
	verified := false
	err = withCAFile(ctx, caFile, cas, func(ctx context.Context, caFile string) error {
		out, errOut, err := e.exec.RunWithExtraFiles(ctx, []ExtraFile{{Data: certs[0], Stdin: true}}, "verify", "-CAfile", caFile)
		if noAnswer := unanswered(ctx, err); noAnswer != nil {
			return noAnswer
		}
		// Whatever openssl says about the certificate names it. Without that it
		// has said nothing, as when a library it needs is missing.
		if !strings.Contains(string(out)+string(errOut), "stdin") {
			return fmt.Errorf("openssl gave no answer: %w", preferStderr(cmp.Or(err, ErrEmptyOutput), errOut))
		}
		stdout, stderr = out, []byte(strings.ReplaceAll(string(errOut), caFile, caPath))
		verified = err == nil && slices.Contains(strings.Split(strings.ReplaceAll(string(out), "\r", ""), "\n"), "stdin: OK")
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("verify certificate: %w", err)
	}
	// openssl read the certificate from its standard input.
	output := strings.ReplaceAll(string(stdout)+string(stderr), "stdin: ", certPath+": ")

	result := &VerifyResult{
		Output: strings.TrimSpace(output),
	}

	if verified {
		result.Valid = true
		return result, nil
	}

	// Build diagnostic details from openssl's words, and not from the file's name.
	said := string(stdout) + string(stderr)
	var details []string
	if strings.Contains(said, "expired") || strings.Contains(said, "Expire") {
		details = append(details, "Certificate or CA has expired")
	}
	if strings.Contains(said, "unable to get local issuer") {
		details = append(details, "Certificate issuer not found in CA bundle")
	}
	if strings.Contains(said, "self") && strings.Contains(said, "signed") {
		details = append(details, "Certificate is self-signed")
	}
	result.Details = strings.Join(details, "; ")

	return result, nil
}

// unanswered returns an error if openssl was stopped, perhaps halfway through what
// it had to say.
func unanswered(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var stopped *exec.ExitError
	if errors.As(err, &stopped) && stopped.ExitCode() == -1 {
		return err
	}
	return nil
}

// withCAFile runs use with the name of a file that holds the certificates cas,
// read from file, and that every openssl can read. That is the file itself when they
// are written there in just this form. Otherwise, for DER, a pipe or a file with a
// byte order mark, it is a copy in a temporary folder, removed also when certconv
// is interrupted.
func withCAFile(ctx context.Context, file input, cas [][]byte, use func(ctx context.Context, caFile string) error) error {
	if !readsOnce(file.path) && holdsAsWritten(file.data, cas) {
		return use(ctx, file.path)
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	dir, err := os.MkdirTemp("", "certconv-ca-*") // mode 0700
	if err != nil {
		return fmt.Errorf("the CA file has to be converted to PEM first, which needs a temporary folder: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	copied := filepath.Join(dir, "ca.pem")
	if err := writeFileExclusive(copied, bytes.Join(cas, nil), 0o600); err != nil {
		return err
	}
	return use(ctx, copied)
}

// holdsAsWritten reports whether every one of the PEM blocks is in data just as
// it stands, with no other blocks between them and no byte order mark. OpenSSL 4
// can stop at a PGP block.
func holdsAsWritten(data []byte, blocks [][]byte) bool {
	data = append([]byte("\n"), bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))...)
	return !bytes.Contains(data, utf8BOM) && bytes.Count(data, []byte("-----BEGIN ")) == len(blocks) && !slices.ContainsFunc(blocks, func(block []byte) bool {
		return !bytes.Contains(data, append([]byte("\n"), bytes.TrimSpace(block)...))
	})
}

// certsAsPEM returns the certificates in the file at path, or only the first, as
// PEM: "openssl verify" has no option for DER input, and LibreSSL's reads only
// PEM. Trust settings in a TRUSTED CERTIFICATE are kept.
func certsAsPEM(in input, firstOnly bool) ([][]byte, error) {
	if ft, err := DetectType(in.path); err == nil && ft == FileTypeDER {
		if err := in.nothingAfterDER(); err != nil {
			return nil, err
		}
		return [][]byte{pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: in.data})}, nil
	}
	first, err := in.first(itemCert)
	if err != nil {
		return nil, err
	}
	if firstOnly {
		return [][]byte{first.pem()}, nil
	}
	certs, err := itemsOf(pemItems(in.data), itemCert)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", in.path, err)
	}
	blocks := make([][]byte, len(certs))
	for i, it := range certs {
		blocks[i] = it.pem()
	}
	return blocks, nil
}

// keyInput finds the first private key in a file, for openssl to read. We always
// pass -passin so that openssl does not prompt.
func keyInput(file input, keyPassword string) (certInput, error) {
	it, err := file.first(itemKey)
	if err != nil {
		return certInput{}, err
	}
	return certInput{
		args:  []string{"-passin", fdArg(0)},
		files: append([]ExtraFile{{Data: []byte(keyPassword)}}, onStdin(it).files...),
	}, nil
}

// pkey runs "openssl pkey" over the first private key in a file.
func (e *Engine) pkey(ctx context.Context, file input, keyPassword string, args ...string) (stdout, stderr []byte, err error) {
	in, err := keyInput(file, keyPassword)
	if err != nil {
		return nil, nil, err
	}
	return e.exec.RunWithExtraFiles(ctx, in.files, slices.Concat([]string{"pkey"}, in.args, args)...)
}

func joinItems(items []pemItem) []byte {
	var out []byte
	for _, it := range items {
		out = append(out, it.pem()...)
	}
	return out
}

// MatchKeyToCert checks whether a private key matches a certificate by comparing
// their derived public keys (works for RSA and EC).
//
// keyPassword may be empty. We always provide an explicit -passin argument so
// openssl does not try to prompt interactively in non-TTY contexts.
func (e *Engine) MatchKeyToCert(ctx context.Context, certPath, keyPath string, keyPassword string) (*MatchResult, error) {
	certFile, err := readInput(certPath)
	if err != nil {
		return nil, fmt.Errorf("read certificate public key: %w", err)
	}
	keyFile, err := readInput(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read key public key: %w", err)
	}
	return e.match(ctx, certFile, keyFile, keyPassword)
}

func (e *Engine) match(ctx context.Context, certFile, keyFile input, keyPassword string) (*MatchResult, error) {
	certPub, err := e.certPublicKey(ctx, certFile)
	if err != nil {
		return nil, err
	}
	return e.matchKeyToPublicKey(ctx, certPub, keyFile, keyPassword)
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

		key, ok := readKeyFile(keyPath)
		if !ok {
			continue
		}

		if attempts == maxKeyCandidates {
			return "", nil
		}
		attempts++

		// The certificate's public key is read once, however many keys are
		// tried. If it cannot be read, no key can match.
		if certPub == nil {
			certFile, err := readInput(certPath)
			if err != nil {
				return "", nil
			}
			if certPub, err = e.certPublicKey(ctx, certFile); err != nil {
				return "", nil
			}
		}
		if r, err := e.matchKeyToPublicKey(ctx, certPub, key, ""); err == nil && r.Match {
			return keyPath, nil
		}
	}
	return "", nil
}

// readKeyFile reads the file at path if it holds a sound private key.
func readKeyFile(path string) (input, bool) {
	if ft, _ := DetectType(path); ft != FileTypeKey && ft != FileTypeCombined {
		return input{}, false
	}
	key, err := readInput(path)
	if err != nil {
		return input{}, false
	}
	_, err = key.first(itemKey)
	return key, err == nil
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

func (e *Engine) certPublicKey(ctx context.Context, certFile input) ([]byte, error) {
	in, err := firstCertInput(certFile)
	if err != nil {
		return nil, fmt.Errorf("read certificate public key: %w", err)
	}
	certPub, certStderr, err := e.x509(ctx, in, "-pubkey", "-noout")
	if err != nil {
		msg := strings.TrimSpace(string(certStderr))
		if msg != "" {
			return nil, fmt.Errorf("read certificate public key: %s", msg)
		}
		return nil, fmt.Errorf("read certificate public key: %w", err)
	}
	return certPub, nil
}

func (e *Engine) matchKeyToPublicKey(ctx context.Context, certPub []byte, keyFile input, keyPassword string) (*MatchResult, error) {
	keyPub, keyStderr, err := e.pkey(ctx, keyFile, keyPassword, "-pubout")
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
