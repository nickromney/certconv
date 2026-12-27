package cert

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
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

func TestValidatePEMCert_Valid(t *testing.T) {
	pair := testutil.MakeCertPair(t)
	if err := ValidatePEMCert(pair.CertPath); err != nil {
		t.Errorf("ValidatePEMCert() unexpected error: %v", err)
	}
}

func TestValidatePEMCert_Invalid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "not-a-cert.pem")
	if err := os.WriteFile(path, []byte("just text"), 0o644); err != nil {
		t.Fatalf("write test file: %v", err)
	}

	if err := ValidatePEMCert(path); err == nil {
		t.Error("expected error for non-cert file")
	}
}

func TestValidatePEMKey_Valid(t *testing.T) {
	pair := testutil.MakeCertPair(t)
	if err := ValidatePEMKey(pair.KeyPath); err != nil {
		t.Errorf("ValidatePEMKey() unexpected error: %v", err)
	}
}

func TestValidatePEMKey_Invalid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "not-a-key.pem")
	if err := os.WriteFile(path, []byte("just text"), 0o644); err != nil {
		t.Fatalf("write test file: %v", err)
	}

	if err := ValidatePEMKey(path); err == nil {
		t.Error("expected error for non-key file")
	}
}

// pemOnlyVerify is LibreSSL's verify: it reads PEM and nothing else, and names
// the file it was given in its answer.
type pemOnlyVerify struct{ seen []string }

func (v *pemOnlyVerify) Run(_ context.Context, args ...string) ([]byte, []byte, error) {
	caPath, certPath := args[2], args[3]
	v.seen = append(v.seen, caPath, certPath)
	for _, path := range []string{caPath, certPath} {
		if err := ValidatePEMCert(path); err != nil {
			return []byte(certPath + ": verification failed\n"), []byte("unable to load certificate"), errors.New("exit status 2")
		}
	}
	return []byte(certPath + ": OK\n"), nil, nil
}

func (v *pemOnlyVerify) RunWithExtraFiles(ctx context.Context, _ []ExtraFile, args ...string) ([]byte, []byte, error) {
	return v.Run(ctx, args...)
}

// The openssl that macOS ships cannot verify a certificate in DER.
func TestVerifyChain_GivesOpenSSLPEM(t *testing.T) {
	dir := t.TempDir()
	root := issue(t, "root", nil, issueOptions{ca: true})
	pemPath, derPath := write(t, dir, "root.pem", root.certPEM()), write(t, dir, "root.crt", root.cert.Raw)
	missing := dir + "/missing.der"
	for _, tc := range []struct {
		certPath, caPath string
		valid            bool
	}{
		{derPath, derPath, true}, {derPath, pemPath, true}, {pemPath, derPath, true}, {pemPath, pemPath, true}, {missing, pemPath, false},
	} {
		exec := &pemOnlyVerify{}
		got, err := NewEngine(exec).VerifyChain(context.Background(), tc.certPath, tc.caPath)
		if err != nil || got.Valid != tc.valid || !strings.HasPrefix(got.Output, tc.certPath+": ") {
			t.Errorf("%s against %s: got %+v, %v", tc.certPath, tc.caPath, got, err)
		}
		for _, path := range exec.seen {
			if _, err := os.Stat(path); err == nil && path != pemPath {
				t.Errorf("%s was left behind", path)
			}
		}
	}
}

// No answer from openssl is not the answer "invalid".
func TestVerifyChain_AnErrorBeforeOpenSSLRunsIsReported(t *testing.T) {
	root := issue(t, "root", nil, issueOptions{ca: true})
	der := write(t, t.TempDir(), "root.der", root.cert.Raw)
	t.Setenv("TMPDIR", t.TempDir()+"/missing")
	if got, err := NewEngine(&pemOnlyVerify{}).VerifyChain(context.Background(), der, der); err == nil {
		t.Errorf("got %+v and no error", got)
	}
}
