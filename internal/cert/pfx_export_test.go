package cert

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// exportRecorder lets the real openssl compare the key with the certificate and
// answers the PKCS#12 export itself, keeping what the export was given.
type exportRecorder struct {
	OSExecutor
	stderr  string // with a failure, what openssl says about it
	fail    bool
	args    []string // with the -out value replaced, as it is a temp path
	secrets []string
	out     string
}

func (r *exportRecorder) RunWithExtraFiles(ctx context.Context, files []ExtraFile, args ...string) ([]byte, []byte, error) {
	i := slices.Index(args, "-out")
	if args[0] != "pkcs12" || i < 0 {
		return r.OSExecutor.RunWithExtraFiles(ctx, files, args...)
	}
	r.out = args[i+1]
	r.args = slices.Clone(args)
	r.args[i+1] = "TEMP"
	r.secrets = nil
	for _, f := range files {
		r.secrets = append(r.secrets, string(f.Data))
	}
	if r.fail {
		return nil, []byte(r.stderr), errExit
	}
	return nil, nil, os.WriteFile(r.out, []byte("a PFX"), 0o600)
}

// The TUI preview is only worth showing if it is the file to-pfx would write.
func TestPFXExport_PreviewAndConversionRunTheSameCommand(t *testing.T) {
	ctx := context.Background()
	p := newPKI(t)
	for _, caPath := range []string{"", p.rootPath} {
		want := []string{"pkcs12", "-export", "-out", "TEMP", "-inkey", p.keyPath, "-in", p.leafPath, "-passin", "fd:3"}
		if caPath != "" {
			want = append(want, "-certfile", caPath)
		}
		want = append(want, "-passout", "fd:4")

		toFile := &exportRecorder{}
		dir := t.TempDir()
		dest := filepath.Join(dir, "out.pfx")
		if err := NewEngine(toFile).ToPFX(ctx, p.leafPath, p.keyPath, dest, "export pw", caPath, "key pw"); err != nil {
			t.Fatal(err)
		}
		if got := []string{"key pw", "export pw"}; !slices.Equal(toFile.args, want) || !slices.Equal(toFile.secrets, got) {
			t.Errorf("ToPFX ran %q with secrets %q", toFile.args, toFile.secrets)
		}
		if filepath.Dir(toFile.out) != dir {
			t.Errorf("ToPFX staged %s, which may not be on the output's filesystem", toFile.out)
		}
		info, err := os.Stat(dest)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("ToPFX wrote mode %o", info.Mode().Perm())
		}
		if got := listDir(t, dir); !slices.Equal(got, []string{"out.pfx"}) {
			t.Errorf("ToPFX left %v", got)
		}

		preview := &exportRecorder{}
		got, err := NewEngine(preview).PFXBytes(ctx, p.leafPath, p.keyPath, "export pw", caPath)
		if err != nil || string(got) != "a PFX" {
			t.Fatalf("PFXBytes: got %q, %v", got, err)
		}
		if !slices.Equal(preview.args, want) || !slices.Equal(preview.secrets, []string{"", "export pw"}) {
			t.Errorf("PFXBytes ran %q with secrets %q", preview.args, preview.secrets)
		}
		if _, err := os.Stat(preview.out); !os.IsNotExist(err) {
			t.Errorf("PFXBytes left %s behind", preview.out)
		}
	}
}

// With several things wrong at once, the first of them is the one reported.
func TestToPFX_ProblemsAreReportedInOrder(t *testing.T) {
	ctx := context.Background()
	p := newPKI(t)
	other := newPKI(t)
	existing := write(t, t.TempDir(), "taken.pfx", []byte("someone else's"))
	noDir := filepath.Join(t.TempDir(), "missing", "out.pfx")

	for _, tc := range []struct {
		label, cert, key, dest, want string
	}{
		{"certificate before key", p.keyPath, p.leafPath, existing, "not a PEM certificate"},
		{"key before output", p.leafPath, p.leafPath, existing, "not a PEM private key"},
		{"output before match", p.leafPath, other.keyPath, existing, "output already exists"},
		{"match before output directory", p.leafPath, other.keyPath, noDir, "private key does NOT match certificate"},
		{"output directory", p.leafPath, p.keyPath, noDir, "create PFX temp file: "},
	} {
		t.Run(tc.label, func(t *testing.T) {
			exec := &exportRecorder{}
			err := NewEngine(exec).ToPFX(ctx, tc.cert, tc.key, tc.dest, "", "", "")
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
			if exec.args != nil {
				t.Error("the export ran")
			}
		})
	}
	if got, _ := os.ReadFile(existing); string(got) != "someone else's" {
		t.Errorf("the existing output now holds %q", got)
	}
}

func TestPFXExport_FailureIsReportedAndLeavesNothing(t *testing.T) {
	ctx := context.Background()
	p := newPKI(t)
	for _, tc := range []struct {
		label, stderr        string
		wantToPFX, wantBytes string
	}{
		{"openssl explains", " Error adding extra certs \n", "create PFX: exit status 1", "create PFX: Error adding extra certs"},
		{"openssl says nothing", "", "create PFX: exit status 1", "create PFX: exit status 1"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			exec := &exportRecorder{fail: true, stderr: tc.stderr}
			dir := t.TempDir()
			if err := NewEngine(exec).ToPFX(ctx, p.leafPath, p.keyPath, filepath.Join(dir, "out.pfx"), "", "", ""); err == nil || err.Error() != tc.wantToPFX {
				t.Errorf("ToPFX: got %v, want %q", err, tc.wantToPFX)
			}
			if got := listDir(t, dir); len(got) != 0 {
				t.Errorf("ToPFX left %v", got)
			}

			_, err := NewEngine(exec).PFXBytes(ctx, p.leafPath, p.keyPath, "", "")
			if err == nil || err.Error() != tc.wantBytes {
				t.Errorf("PFXBytes: got %v, want %q", err, tc.wantBytes)
			}
			if tc.stderr == "" && !errors.Is(err, errExit) {
				t.Errorf("PFXBytes: %v does not wrap the exit error", err)
			}
			if _, err := os.Stat(exec.out); !os.IsNotExist(err) {
				t.Errorf("PFXBytes left %s behind", exec.out)
			}
		})
	}
}
