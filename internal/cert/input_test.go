package cert

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A DER file holds one certificate or key. openssl would read the first of two
// joined together and not mention the other.
func TestDERWithMoreAfterIt(t *testing.T) {
	ctx := context.Background()
	eng := NewDefaultEngine()
	p := newPKI(t)
	key := write(t, p.dir, "key.pem", p.leaf.keyPEM(t))
	keyDER, err := eng.DERBytes(ctx, key, "", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		label string
		after []byte
		ok    bool
	}{{"nothing", nil, true}, {"a newline", []byte("\r\n"), true}, {"another certificate", p.root.cert.Raw, false}, {"a byte", []byte("x"), false}} {
		dir := t.TempDir()
		file := write(t, dir, "leaf.der", slices.Concat(p.leaf.cert.Raw, tc.after))
		crt := write(t, dir, "leaf.crt", slices.Concat(p.leaf.cert.Raw, tc.after))
		ca := write(t, dir, "ca.der", slices.Concat(p.root.cert.Raw, tc.after))
		twoKeys := write(t, dir, "key.der", slices.Concat(keyDER, tc.after))
		if _, err := eng.Expiry(ctx, crt, 0); len(tc.after) > 0 && !tc.ok && (err == nil || !strings.Contains(err.Error(), "more bytes after")) {
			t.Errorf("named .crt, then %s: got %v", tc.label, err)
		}
		for name, op := range map[string]func() error{
			"expiry":     func() error { _, err := eng.Expiry(ctx, file, 0); return err },
			"match":      func() error { _, err := eng.MatchKeyToCert(ctx, file, key, ""); return err },
			"details":    func() error { _, err := eng.Details(ctx, file, ""); return err },
			"verify":     func() error { _, err := eng.VerifyChain(ctx, file, p.rootPath); return err },
			"verify, CA": func() error { _, err := eng.VerifyChain(ctx, p.leafPath, ca); return err },
			"to PEM":     func() error { return eng.FromDER(ctx, file, filepath.Join(dir, "out.pem"), false, "") },
			"key to PEM": func() error { return eng.FromDER(ctx, twoKeys, filepath.Join(dir, "key.pem"), true, "") },
		} {
			if err := op(); (err == nil) != tc.ok || err != nil && !strings.Contains(err.Error(), "more bytes after") {
				t.Errorf("%s then %s: got %v", name, tc.label, err)
			}
		}
	}
}

// losingExecutor leaves the last certificate out of a PFX.
type losingExecutor struct{ OSExecutor }

func (l *losingExecutor) RunWithExtraFiles(ctx context.Context, files []ExtraFile, args ...string) ([]byte, []byte, error) {
	if slices.Contains(args, "-export") {
		files = slices.Clone(files)
		last := &files[len(files)-1]
		items := pemItems(last.Data)
		last.Data = joinItems(items[:len(items)-1])
	}
	return l.OSExecutor.RunWithExtraFiles(ctx, files, args...)
}

func TestToPFX_CountsWhatItWrote(t *testing.T) {
	p := newPKI(t)
	dir := t.TempDir()
	err := NewEngine(&losingExecutor{}).ToPFX(context.Background(), p.leafPath, p.keyPath, filepath.Join(dir, "a.pfx"), "pw", p.rootPath, "")
	if err == nil || !strings.Contains(err.Error(), "has 2 certificates and the output would have 1") {
		t.Errorf("got %v", err)
	}
	if left := listDir(t, dir); len(left) != 0 {
		t.Errorf("wrote %v", left)
	}
	if err := sameCount(p.leaf.certPEM(), 2); err == nil {
		t.Error("combine would not notice either")
	}
	// The same certificate twice is still two.
	twice := write(t, p.dir, "twice.pem", slices.Concat(p.root.certPEM(), p.leaf.certPEM(), p.root.certPEM()))
	if err := NewDefaultEngine().ToPFX(context.Background(), p.leafPath, p.keyPath, filepath.Join(dir, "b.pfx"), "pw", twice, ""); err != nil {
		t.Error(err)
	}
}

// An openssl that did not get as far as the certificate has not judged it.
func TestVerifyChain_WhenOpenSSLGivesNoAnswer(t *testing.T) {
	p := newPKI(t)
	for _, tc := range []struct {
		stderr string
		err    error
	}{{"openssl: error while loading shared libraries: libssl.so.3\n", errExit}, {"", errExit}, {"", nil}} {
		exec := &scriptedExecutor{answer: func([]string) (string, string, error) { return "", tc.stderr, tc.err }}
		got, err := NewEngine(exec).VerifyChain(context.Background(), p.leafPath, p.rootPath)
		if err == nil || !strings.Contains(err.Error(), "gave no answer: ") || !strings.Contains(err.Error(), strings.TrimSpace(tc.stderr)) {
			t.Errorf("%q, %v: got %+v, %v", tc.stderr, tc.err, got, err)
		}
	}
}
