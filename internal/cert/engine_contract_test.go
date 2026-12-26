package cert

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/nickromney/certconv/test/testutil"
)

// These tests back promises made in SECURITY.md and docs/INTERNALS.md for
// every engine operation at once, so a new operation has to be added here
// before the promise can be said to cover it.

type recordedCall struct {
	args  []string
	files []ExtraFile
}

// recordingExecutor runs the real openssl and keeps what it was asked to run.
type recordingExecutor struct {
	mu    sync.Mutex
	calls []recordedCall
}

func (r *recordingExecutor) Run(ctx context.Context, args ...string) ([]byte, []byte, error) {
	return r.RunWithExtraFiles(ctx, nil, args...)
}

func (r *recordingExecutor) RunWithExtraFiles(ctx context.Context, files []ExtraFile, args ...string) ([]byte, []byte, error) {
	r.mu.Lock()
	r.calls = append(r.calls, recordedCall{args: slices.Clone(args), files: slices.Clone(files)})
	r.mu.Unlock()
	return (&OSExecutor{}).RunWithExtraFiles(ctx, files, args...)
}

var fdArgRE = regexp.MustCompile(`^fd:(\d)$`)

// SECURITY.md: "Passwords for PFX operations are passed via file descriptors
// or temp files, never via command-line arguments visible in ps output."
func TestSecretsReachOpenSSLByFileDescriptorNeverArgv(t *testing.T) {
	const (
		pfxSecret = "pfx-Sentinel-7f3a"
		keySecret = "key-Sentinel-91c2"
	)
	ctx := context.Background()
	pair := testutil.MakeCertPair(t)
	fixtures := t.TempDir()

	pfx := filepath.Join(fixtures, "bundle.pfx")
	if err := NewDefaultEngine().ToPFX(ctx, pair.CertPath, pair.KeyPath, pfx, pfxSecret, "", ""); err != nil {
		t.Fatal(err)
	}
	derKey := filepath.Join(fixtures, "key.der")
	if err := NewDefaultEngine().ToDER(ctx, pair.KeyPath, derKey, true, ""); err != nil {
		t.Fatal(err)
	}

	type delivery struct{ flag, secret string }
	ops := []struct {
		name string
		run  func(eng *Engine, out string) error
		want []delivery
	}{
		{"ToPFX", func(eng *Engine, out string) error {
			return eng.ToPFX(ctx, pair.CertPath, pair.KeyPath, filepath.Join(out, "o.pfx"), pfxSecret, "", keySecret)
		}, []delivery{{"-passin", keySecret}, {"-passout", pfxSecret}}},
		{"PFXBytes", func(eng *Engine, _ string) error {
			_, err := eng.PFXBytes(ctx, pair.CertPath, pair.KeyPath, pfxSecret, "")
			return err
		}, []delivery{{"-passout", pfxSecret}}},
		{"FromPFX", func(eng *Engine, out string) error {
			_, err := eng.FromPFX(ctx, pfx, out, pfxSecret)
			return err
		}, []delivery{{"-passin", pfxSecret}}},
		// Summary runs this for a PFX it cannot open in process.
		{"summaryFromOpenSSL", func(eng *Engine, _ string) error {
			_, err := eng.summaryFromOpenSSL(ctx, pfx, pfxSecret)
			return err
		}, []delivery{{"-passin", pfxSecret}}},
		{"Details", func(eng *Engine, _ string) error {
			_, err := eng.Details(ctx, pfx, pfxSecret)
			return err
		}, []delivery{{"-passin", pfxSecret}}},
		{"PFXCertsPEM", func(eng *Engine, _ string) error {
			_, err := eng.PFXCertsPEM(ctx, pfx, pfxSecret)
			return err
		}, []delivery{{"-passin", pfxSecret}}},
		{"ToDER key", func(eng *Engine, out string) error {
			return eng.ToDER(ctx, pair.KeyPath, filepath.Join(out, "k.der"), true, keySecret)
		}, []delivery{{"-passin", keySecret}}},
		{"FromDER key", func(eng *Engine, out string) error {
			return eng.FromDER(ctx, derKey, filepath.Join(out, "k.pem"), true, keySecret)
		}, []delivery{{"-passin", keySecret}}},
		{"CombinePEM", func(eng *Engine, out string) error {
			return eng.CombinePEM(ctx, pair.CertPath, pair.KeyPath, filepath.Join(out, "c.pem"), "", keySecret)
		}, []delivery{{"-passin", keySecret}}},
		{"MatchKeyToCert", func(eng *Engine, _ string) error {
			_, err := eng.MatchKeyToCert(ctx, pair.CertPath, pair.KeyPath, keySecret)
			return err
		}, []delivery{{"-passin", keySecret}}},
		{"FindMatchingKey", func(eng *Engine, _ string) error {
			found, err := eng.FindMatchingKey(ctx, pair.CertPath)
			if err == nil && found != pair.KeyPath {
				err = fmt.Errorf("found %q", found)
			}
			return err
		}, []delivery{{"-passin", ""}}},
	}

	for _, op := range ops {
		t.Run(op.name, func(t *testing.T) {
			rec := &recordingExecutor{}
			if err := op.run(NewEngine(rec), t.TempDir()); err != nil {
				t.Fatalf("operation failed, so its arguments prove nothing: %v", err)
			}
			if len(rec.calls) == 0 {
				t.Fatal("openssl was never called")
			}

			delivered := map[delivery]bool{}
			for _, call := range rec.calls {
				for i, arg := range call.args {
					for _, secret := range []string{pfxSecret, keySecret} {
						if strings.Contains(arg, secret) {
							t.Errorf("secret in argv: openssl %s", strings.Join(call.args, " "))
						}
					}
					if arg != "-passin" && arg != "-passout" {
						continue
					}
					if i+1 >= len(call.args) {
						t.Fatalf("%s has no value: %v", arg, call.args)
					}
					m := fdArgRE.FindStringSubmatch(call.args[i+1])
					if m == nil {
						t.Fatalf("%s %q is not an inherited file descriptor", arg, call.args[i+1])
					}
					// exec.Cmd.ExtraFiles start at descriptor 3.
					index := int(m[1][0]-'0') - 3
					if index < 0 || index >= len(call.files) {
						t.Fatalf("%s %s names a descriptor that was not passed (%d files)", arg, call.args[i+1], len(call.files))
					}
					delivered[delivery{arg, string(call.files[index].Data)}] = true
				}
			}
			for _, want := range op.want {
				if !delivered[want] {
					t.Errorf("%s never received its secret through a descriptor", want.flag)
				}
			}
		})
	}
}

// snapshot records every file under dir with its content and mode.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		out[rel] = info.Mode().String() + " " + string(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func makeP7B(t *testing.T, dir string, certPaths ...string) string {
	t.Helper()
	path := filepath.Join(dir, "bundle.p7b")
	args := []string{"crl2pkcs7", "-nocrl", "-out", path}
	for _, c := range certPaths {
		args = append(args, "-certfile", c)
	}
	if out, err := exec.Command("openssl", args...).CombinedOutput(); err != nil {
		t.Fatalf("openssl crl2pkcs7: %v\n%s", err, out)
	}
	return path
}

// SECURITY.md: "It does not modify existing files (all outputs use
// exclusive-create)". README.md: "outputs are created exclusively; you must
// pick a different name".
//
// Every operation that writes is run against a destination that already
// exists. The whole output directory must be byte-for-byte and mode-for-mode
// what it was: nothing replaced, nothing half-written, no temp file left.
func TestEveryWriterRefusesAnExistingDestination(t *testing.T) {
	ctx := context.Background()
	eng := NewDefaultEngine()
	pair := testutil.MakeCertPair(t)
	fixtures := t.TempDir()

	derCert := filepath.Join(fixtures, "cert.der")
	derKey := filepath.Join(fixtures, "key.der")
	b64 := filepath.Join(fixtures, "cert.b64")
	pfx := filepath.Join(fixtures, "bundle.pfx")
	for _, err := range []error{
		eng.ToDER(ctx, pair.CertPath, derCert, false, ""),
		eng.ToDER(ctx, pair.KeyPath, derKey, true, ""),
		eng.ToBase64(ctx, pair.CertPath, b64),
		// The CA slot is filled so FromPFX has three outputs to publish.
		eng.ToPFX(ctx, pair.CertPath, pair.KeyPath, pfx, "", pair.CertPath, ""),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}

	cases := []struct {
		name     string
		existing string // file name inside the output directory
		run      func(dir, dest string) error
	}{
		{"ToDER cert", "out.der", func(_, dest string) error { return eng.ToDER(ctx, pair.CertPath, dest, false, "") }},
		{"ToDER key", "out.der", func(_, dest string) error { return eng.ToDER(ctx, pair.KeyPath, dest, true, "") }},
		{"FromDER cert", "out.pem", func(_, dest string) error { return eng.FromDER(ctx, derCert, dest, false, "") }},
		{"FromDER key", "out.pem", func(_, dest string) error { return eng.FromDER(ctx, derKey, dest, true, "") }},
		{"ToBase64", "out.b64", func(_, dest string) error { return eng.ToBase64(ctx, pair.CertPath, dest) }},
		{"FromBase64", "out.pem", func(_, dest string) error { return eng.FromBase64(ctx, b64, dest) }},
		{"ToPFX", "out.pfx", func(_, dest string) error {
			return eng.ToPFX(ctx, pair.CertPath, pair.KeyPath, dest, "", "", "")
		}},
		{"CombinePEM", "out.pem", func(_, dest string) error {
			return eng.CombinePEM(ctx, pair.CertPath, pair.KeyPath, dest, "", "")
		}},
		{"FromPFX certificate", "bundle.crt", func(dir, _ string) error { _, err := eng.FromPFX(ctx, pfx, dir, ""); return err }},
		{"FromPFX private key", "bundle.key", func(dir, _ string) error { _, err := eng.FromPFX(ctx, pfx, dir, ""); return err }},
		{"FromPFX CA bundle", "bundle-ca.crt", func(dir, _ string) error { _, err := eng.FromPFX(ctx, pfx, dir, ""); return err }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			dest := filepath.Join(dir, tc.existing)
			if err := os.WriteFile(dest, []byte("irreplaceable"), 0o640); err != nil {
				t.Fatal(err)
			}
			before := snapshot(t, dir)

			err := tc.run(dir, dest)

			var exists *OutputExistsError
			if !errors.As(err, &exists) {
				t.Fatalf("got %v, want an OutputExistsError", err)
			}
			if exists.Path != dest {
				t.Errorf("error names %q, want %q", exists.Path, dest)
			}
			// Undoing a half-published set of files is part of refusing, not
			// a second failure to report.
			if strings.Contains(err.Error(), "rollback") {
				t.Errorf("a clean refusal reported a rollback problem: %v", err)
			}
			if exists.Suggest == dest || filepath.Dir(exists.Suggest) != dir {
				t.Errorf("suggestion %q is not a different name in the same directory", exists.Suggest)
			}
			if _, statErr := os.Lstat(exists.Suggest); !os.IsNotExist(statErr) {
				t.Errorf("suggestion %q is not free", exists.Suggest)
			}
			if after := snapshot(t, dir); !mapsEqual(before, after) {
				t.Errorf("output directory changed:\nbefore %v\nafter  %v", before, after)
			}
		})
	}

	// FromP7B names its own outputs, so it steps past a taken name instead of
	// failing. The taken file must still be untouched.
	t.Run("FromP7B", func(t *testing.T) {
		p7b := makeP7B(t, fixtures, pair.CertPath)
		dir := t.TempDir()
		taken := filepath.Join(dir, "bundle-0.pem")
		if err := os.WriteFile(taken, []byte("irreplaceable"), 0o640); err != nil {
			t.Fatal(err)
		}
		before := snapshot(t, dir)

		res, err := eng.FromP7B(ctx, p7b, dir)
		if err != nil {
			t.Fatal(err)
		}
		after := snapshot(t, dir)
		if after["bundle-0.pem"] != before["bundle-0.pem"] {
			t.Errorf("existing file changed: %q", after["bundle-0.pem"])
		}
		if len(res.CertFiles) != 1 || res.CertFiles[0] == taken {
			t.Fatalf("got outputs %v, want one new file", res.CertFiles)
		}
		if len(after) != 2 {
			t.Errorf("directory holds %d files, want the existing one and one new one", len(after))
		}
		want, _ := ParseCertFile(pair.CertPath)
		got, err := ParseCertFile(res.CertFiles[0])
		if err != nil || !got.Equal(want) {
			t.Errorf("extracted file is not the bundled certificate: %v", err)
		}
	})
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// docs/INTERNALS.md, "Temp file permissions": "key files target 0o600 ... and
// cert files target 0o644". Anything that can hold a private key must be
// readable by its owner alone.
func TestOutputsThatCanHoldAKeyArePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not enforced on Windows")
	}
	ctx := context.Background()
	eng := NewDefaultEngine()
	pair := testutil.MakeCertPair(t)
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	pfxOut := filepath.Join(dir, "extracted")

	steps := []error{
		eng.ToPFX(ctx, pair.CertPath, pair.KeyPath, path("bundle.pfx"), "", pair.CertPath, ""),
		eng.ToDER(ctx, pair.CertPath, path("cert.der"), false, ""),
		eng.ToDER(ctx, pair.KeyPath, path("key.der"), true, ""),
		eng.FromDER(ctx, path("cert.der"), path("cert.pem"), false, ""),
		eng.FromDER(ctx, path("key.der"), path("key.pem"), true, ""),
		eng.ToBase64(ctx, pair.KeyPath, path("key.b64")),
		eng.FromBase64(ctx, path("key.b64"), path("key-decoded.pem")),
		eng.CombinePEM(ctx, pair.CertPath, pair.KeyPath, path("combined.pem"), "", ""),
	}
	for i, err := range steps {
		if err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
	}
	if _, err := eng.FromPFX(ctx, path("bundle.pfx"), pfxOut, ""); err != nil {
		t.Fatal(err)
	}

	for name, want := range map[string]os.FileMode{
		"bundle.pfx":              0o600,
		"key.der":                 0o600,
		"key.pem":                 0o600,
		"key.b64":                 0o600,
		"key-decoded.pem":         0o600,
		"combined.pem":            0o600,
		"extracted":               0o700 | os.ModeDir,
		"extracted/bundle.key":    0o600,
		"cert.der":                0o644,
		"cert.pem":                0o644,
		"extracted/bundle.crt":    0o644,
		"extracted/bundle-ca.crt": 0o644,
	} {
		info, err := os.Stat(path(name))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := info.Mode() & (os.ModePerm | os.ModeDir); got != want {
			t.Errorf("%s has mode %v, want %v", name, got, want)
		}
	}
}
