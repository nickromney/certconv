package cert

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/nickromney/certconv/test/testutil"
)

func TestVerifyChain_SelfSigned(t *testing.T) {
	pair := testutil.MakeCertPair(t)
	eng := NewDefaultEngine()

	// Self-signed cert verified against itself
	result, err := eng.VerifyChain(context.Background(), pair.CertPath, pair.CertPath)
	if err != nil {
		t.Fatalf("VerifyChain() error = %v", err)
	}

	if !result.Valid {
		t.Errorf("expected self-signed cert to verify against itself, output: %s", result.Output)
	}
}

func TestVerifyChain_WrongCA(t *testing.T) {
	pair1 := testutil.MakeCertPair(t)
	pair2 := testutil.MakeCertPair(t)
	eng := NewDefaultEngine()

	// cert from pair1 against CA from pair2 should fail
	result, err := eng.VerifyChain(context.Background(), pair1.CertPath, pair2.CertPath)
	if err != nil {
		t.Fatalf("VerifyChain() error = %v", err)
	}

	if result.Valid {
		t.Error("expected verification to fail with wrong CA")
	}
}

func TestMatchKeyToCert_Match(t *testing.T) {
	pair := testutil.MakeCertPair(t)
	eng := NewDefaultEngine()

	result, err := eng.MatchKeyToCert(context.Background(), pair.CertPath, pair.KeyPath, "")
	if err != nil {
		t.Fatalf("MatchKeyToCert() error = %v", err)
	}

	if !result.Match {
		t.Error("expected key to match cert")
	}
}

func TestMatchKeyToCert_NoMatch(t *testing.T) {
	pair1 := testutil.MakeCertPair(t)
	pair2 := testutil.MakeCertPair(t)
	eng := NewDefaultEngine()

	result, err := eng.MatchKeyToCert(context.Background(), pair1.CertPath, pair2.KeyPath, "")
	if err != nil {
		t.Fatalf("MatchKeyToCert() error = %v", err)
	}

	if result.Match {
		t.Error("expected key NOT to match cert from different pair")
	}
}

// validatePEMCert checks that the first certificate in a PEM file is sound.
func validatePEMCert(path string) error {
	_, err := firstItemIn(path, itemCert)
	return err
}

// validatePEMKey checks that the first private key in a PEM file is sound.
func validatePEMKey(path string) error {
	_, err := firstItemIn(path, itemKey)
	return err
}

func TestValidatePEMCert_Valid(t *testing.T) {
	pair := testutil.MakeCertPair(t)
	if err := validatePEMCert(pair.CertPath); err != nil {
		t.Errorf("validatePEMCert() unexpected error: %v", err)
	}
}

func TestValidatePEMCert_Invalid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "not-a-cert.pem")
	if err := os.WriteFile(path, []byte("just text"), 0o644); err != nil {
		t.Fatalf("write test file: %v", err)
	}

	if err := validatePEMCert(path); err == nil {
		t.Error("expected error for non-cert file")
	}
}

func TestValidatePEMKey_Valid(t *testing.T) {
	pair := testutil.MakeCertPair(t)
	if err := validatePEMKey(pair.KeyPath); err != nil {
		t.Errorf("validatePEMKey() unexpected error: %v", err)
	}
}

func TestValidatePEMKey_Invalid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "not-a-key.pem")
	if err := os.WriteFile(path, []byte("just text"), 0o644); err != nil {
		t.Fatalf("write test file: %v", err)
	}

	if err := validatePEMKey(path); err == nil {
		t.Error("expected error for non-key file")
	}
}

// pemOnlyVerify is LibreSSL's verify: it reads PEM and nothing else, and names
// the file it was given in its answer.
type pemOnlyVerify struct{ seen []string }

func (v *pemOnlyVerify) Run(ctx context.Context, args ...string) ([]byte, []byte, error) {
	return v.RunWithExtraFiles(ctx, nil, args...)
}

func (v *pemOnlyVerify) RunWithExtraFiles(_ context.Context, files []ExtraFile, args ...string) ([]byte, []byte, error) {
	ca, err := os.ReadFile(args[2])
	if err != nil {
		return nil, nil, err
	}
	for _, data := range [][]byte{files[0].Data, ca} {
		v.seen = append(v.seen, string(data))
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----\n")) {
			return []byte("stdin: verification failed\n"), []byte("unable to load certificate"), errors.New("exit status 2")
		}
	}
	return []byte("stdin: OK\n"), nil, nil
}

// The openssl that macOS ships cannot verify a certificate in DER.
func TestVerifyChain_GivesOpenSSLPEM(t *testing.T) {
	dir := t.TempDir()
	root := issue(t, "root", nil, issueOptions{ca: true})
	pemPath, derPath := write(t, dir, "root.pem", root.certPEM()), write(t, dir, "root.crt", root.cert.Raw)
	for _, tc := range []struct {
		certPath, caPath string
		valid            bool
	}{
		{derPath, derPath, true}, {derPath, pemPath, true}, {pemPath, derPath, true}, {pemPath, pemPath, true},
	} {
		exec := &pemOnlyVerify{}
		got, err := NewEngine(exec).VerifyChain(context.Background(), tc.certPath, tc.caPath)
		if err != nil || got.Valid != tc.valid || !strings.HasPrefix(got.Output, tc.certPath+": ") {
			t.Errorf("%s against %s: got %+v, %v", tc.certPath, tc.caPath, got, err)
		}
	}
	if got, err := NewEngine(&pemOnlyVerify{}).VerifyChain(context.Background(), dir+"/missing.der", pemPath); err == nil {
		t.Errorf("a missing file: got %+v", got)
	}
}

// A copy of the CA file is made only when some openssl could not read the file
// itself, and it is gone afterwards.
func TestVerifyChain_TemporaryFolder(t *testing.T) {
	ctx := context.Background()
	p := newPKI(t)
	root := p.root.certPEM()
	missing := filepath.Join(t.TempDir(), "missing")
	for name, tc := range map[string]struct {
		ca     []byte
		copied bool
	}{
		"PEM":               {root, false},
		"text and Windows":  {append([]byte("a CA\r\n"), bytes.ReplaceAll(root, []byte("\n"), []byte("\r\n"))...), false},
		"no final newline":  {bytes.TrimSpace(root), false},
		"DER":               {p.root.cert.Raw, true},
		"a byte order mark": {append(bytes.Clone(utf8BOM), root...), true},
		"a mark further on": {slices.Concat(p.leaf.certPEM(), utf8BOM, root), true},
		"blank lines in it": {bytes.ReplaceAll(root, []byte("\n"), []byte("\n\n")), true},
		"short lines":       {bytes.Replace(root, []byte("MII"), []byte("M\nII"), 1), true},
		"PGP around it":     {slices.Concat([]byte(pgpSignature), root, []byte(pgpSignature)), true},
	} {
		ca := write(t, p.dir, "ca", tc.ca)
		tmp := t.TempDir()
		t.Setenv("TMPDIR", tmp)
		t.Setenv("TMP", tmp) // Windows
		exec := &recordingExecutor{}
		if v, err := NewEngine(exec).VerifyChain(ctx, p.leafPath, ca); err != nil || !v.Valid || strings.Contains(v.Output, "stdin") {
			t.Errorf("%s: got %+v, %v", name, v, err)
		}
		if given := exec.calls[0].args[2]; (given != ca) != tc.copied {
			t.Errorf("%s: openssl was given %s", name, given)
		}
		if left := listDir(t, tmp); len(left) != 0 {
			t.Errorf("%s: left %v", name, left)
		}

		t.Setenv("TMPDIR", missing)
		t.Setenv("TMP", missing)
		_, err := NewEngine(exec).VerifyChain(ctx, p.leafPath, ca)
		if tc.copied != (err != nil && strings.Contains(err.Error(), "needs a temporary folder")) {
			t.Errorf("%s: without a temporary folder: %v", name, err)
		}
	}
}

// Being stopped is not the answer "invalid", and removes the copy.
func TestVerifyChain_WhenStopped(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no signals to send")
	}
	p := newPKI(t)
	der := write(t, p.dir, "ca.der", p.root.cert.Raw)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		exec := &waitingExecutor{started: func() {
			if left := listDir(t, tmp); len(left) != 1 {
				t.Errorf("%v: no copy in %v", sig, left)
			}
			self, err := os.FindProcess(os.Getpid())
			if err == nil {
				err = self.Signal(sig)
			}
			if err != nil {
				t.Error(err)
			}
		}}
		if v, err := NewEngine(exec).VerifyChain(context.Background(), p.leafPath, der); !errors.Is(err, context.Canceled) {
			t.Errorf("%v: got %+v, %v", sig, v, err)
		}
		if left := listDir(t, tmp); len(left) != 0 {
			t.Errorf("%v: left %v", sig, left)
		}
	}

	// openssl itself was killed, or is not installed.
	t.Setenv("PATH", t.TempDir())
	write(t, os.Getenv("PATH"), "readme", nil)
	if v, err := NewDefaultEngine().VerifyChain(context.Background(), p.leafPath, p.rootPath); err == nil {
		t.Errorf("no openssl: got %+v", v)
	}
	script := write(t, os.Getenv("PATH"), "openssl", []byte("#!/bin/sh\nkill -9 $$\n"))
	if err := os.Chmod(script, 0o700); err != nil {
		t.Fatal(err)
	}
	if v, err := NewDefaultEngine().VerifyChain(context.Background(), p.leafPath, p.rootPath); err == nil {
		t.Errorf("openssl killed: got %+v", v)
	}
}

// waitingExecutor is an openssl that runs until it is stopped.
type waitingExecutor struct{ started func() }

func (w *waitingExecutor) Run(ctx context.Context, args ...string) ([]byte, []byte, error) {
	return w.RunWithExtraFiles(ctx, nil, args...)
}

func (w *waitingExecutor) RunWithExtraFiles(ctx context.Context, _ []ExtraFile, _ ...string) ([]byte, []byte, error) {
	w.started()
	<-ctx.Done()
	return nil, nil, errExit
}
