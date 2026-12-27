package cert

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeOpenSSL puts a script named openssl first on PATH. It records its
// arguments, what is in the temp directory while it runs, and whatever it can
// read from the descriptors a passphrase would arrive on.
func fakeOpenSSL(t *testing.T) (record string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell and inherited file descriptors")
	}
	bin, record, tmp := t.TempDir(), t.TempDir(), t.TempDir()
	script := `#!/bin/sh
printf '%s\n' "$@" > "$FAKE_RECORD/argv"
ls -A "$TMPDIR" > "$FAKE_RECORD/tmpdir"
for fd in 3 4 5; do
  if [ -e "/dev/fd/$fd" ]; then
    : > "$FAKE_RECORD/open$fd"
    if [ -n "$FAKE_READ_FDS" ]; then cat "/dev/fd/$fd" > "$FAKE_RECORD/fd$fd"; fi
  fi
done
printf 'to stdout'
printf 'to stderr' >&2
exit "${FAKE_EXIT:-0}"
`
	if err := os.WriteFile(filepath.Join(bin, "openssl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("TMPDIR", tmp)
	t.Setenv("FAKE_RECORD", record)
	t.Setenv("FAKE_READ_FDS", "")
	return record
}

func recorded(t *testing.T, record, name string) (string, bool) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(record, name))
	if os.IsNotExist(err) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(data), true
}

// docs/INTERNALS.md, "File-descriptor secret passing": on Unix the password
// "exists only in kernel pipe buffers private to the process". This drives
// the real OSExecutor and looks at what the child process was given.
func TestOSExecutor_HandsSecretsToTheChildOnDescriptorsOnly(t *testing.T) {
	record := fakeOpenSSL(t)
	// Only here does the fake read its descriptors: they are ours and end.
	// One inherited from whoever started the tests (a git hook hands its
	// children an open pipe) never ends, and reading it would hang.
	t.Setenv("FAKE_READ_FDS", "1")
	ctx := context.Background()
	args := []string{"pkcs12", "-passin", "fd:3", "-passout", "fd:4", "-in", "bundle.pfx"}

	stdout, stderr, err := (&OSExecutor{}).RunWithExtraFiles(ctx, []ExtraFile{
		{Data: []byte("first secret")},
		{Data: []byte("ends in newline\n")},
		{Data: nil},
	}, args...)
	if err != nil || string(stdout) != "to stdout" || string(stderr) != "to stderr" {
		t.Fatalf("got %q, %q, %v", stdout, stderr, err)
	}

	if argv, _ := recorded(t, record, "argv"); argv != strings.Join(args, "\n")+"\n" {
		t.Errorf("the child was run with:\n%s", argv)
	}
	if left, _ := recorded(t, record, "tmpdir"); left != "" {
		t.Errorf("a secret was written to disk while openssl ran: %q", left)
	}
	// Each secret arrives as exactly one line.
	for name, want := range map[string]string{"fd3": "first secret\n", "fd4": "ends in newline\n", "fd5": "\n"} {
		if got, ok := recorded(t, record, name); !ok || got != want {
			t.Errorf("%s: child read %q (open: %v), want %q", name, got, ok, want)
		}
	}

	t.Run("without secrets no extra descriptor is open", func(t *testing.T) {
		record := fakeOpenSSL(t)
		// What any child of this process has open on descriptor 3, which is
		// not always nothing: see above.
		if err := exec.Command("openssl", "version").Run(); err != nil {
			t.Fatal(err)
		}
		_, inherited := recorded(t, record, "open3")
		if err := os.RemoveAll(filepath.Join(record, "open3")); err != nil {
			t.Fatal(err)
		}

		if _, _, err := (&OSExecutor{}).Run(ctx, "version"); err != nil {
			t.Fatal(err)
		}
		if argv, _ := recorded(t, record, "argv"); argv != "version\n" {
			t.Errorf("argv: %q", argv)
		}
		if _, open := recorded(t, record, "open3"); open != inherited {
			t.Errorf("descriptor 3 open in openssl: %v; in a plain child of this process: %v", open, inherited)
		}
	})

	t.Run("a failing openssl still returns what it printed", func(t *testing.T) {
		fakeOpenSSL(t)
		t.Setenv("FAKE_EXIT", "3")
		stdout, stderr, err := (&OSExecutor{}).Run(ctx, "x509")
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 3 || string(stdout) != "to stdout" || string(stderr) != "to stderr" {
			t.Errorf("got %q, %q, %v", stdout, stderr, err)
		}
	})
}

// A secret larger than a pipe's buffer must neither block the caller nor be
// cut short, whether or not openssl reads it.
func TestOSExecutor_ASecretLargerThanThePipeBufferDoesNotHang(t *testing.T) {
	big := bytes.Repeat([]byte("x"), 1<<20)
	for label, reads := range map[string]string{"openssl reads it": "1", "openssl ignores it": ""} {
		t.Run(label, func(t *testing.T) {
			record := fakeOpenSSL(t)
			t.Setenv("FAKE_READ_FDS", reads)
			done := make(chan error, 1)
			go func() {
				_, _, err := (&OSExecutor{}).RunWithExtraFiles(context.Background(), []ExtraFile{{Data: big}, {Data: big}}, "pkcs12")
				done <- err
			}()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("still blocked after 10s")
			}
			if reads == "" {
				return
			}
			for _, name := range []string{"fd3", "fd4"} {
				if got, _ := recorded(t, record, name); got != string(big)+"\n" {
					t.Errorf("%s: child read %d bytes, want %d", name, len(got), len(big)+1)
				}
			}
		})
	}
}

// The caller owns the bytes of a secret and may reuse or wipe them once the call
// returns, however it ended. No writer may still be reading them then.
func TestOSExecutor_NothingUsesASecretAfterTheCallReturns(t *testing.T) {
	// Longer than a pipe buffer, and ending in a newline so that it is written
	// from the caller's own memory and not from a copy.
	secret := func() []byte { return append(bytes.Repeat([]byte("x"), 1<<20), '\n') }
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	for label, tc := range map[string]struct {
		ctx     context.Context
		script  string // what openssl does; "" means it is not installed
		wantErr bool
	}{
		"openssl is not installed":           {ctx: context.Background(), wantErr: true},
		"cancelled before openssl starts":    {ctx: cancelled, script: "exit 0", wantErr: true},
		"openssl reads it all":               {ctx: context.Background(), script: "cat <&3 >/dev/null; cat <&4 >/dev/null"},
		"openssl reads none":                 {ctx: context.Background(), script: "exit 0"},
		"openssl fails part way":             {ctx: context.Background(), script: "head -c 10 <&3 >/dev/null; exit 1", wantErr: true},
		"a process openssl left has it open": {ctx: context.Background(), script: "sleep 5 >/dev/null 2>&1 & exit 0"},
	} {
		t.Run(label, func(t *testing.T) {
			if runtime.GOOS == "windows" {
				t.Skip("needs a POSIX shell and inherited file descriptors")
			}
			bin := t.TempDir()
			path := bin
			if tc.script != "" {
				if err := os.WriteFile(filepath.Join(bin, "openssl"), []byte("#!/bin/sh\n"+tc.script+"\n"), 0o755); err != nil {
					t.Fatal(err)
				}
				path += string(os.PathListSeparator) + os.Getenv("PATH")
			}
			t.Setenv("PATH", path)

			files := []ExtraFile{{Data: secret()}, {Data: secret()}}
			start := time.Now()
			_, _, err := (&OSExecutor{}).RunWithExtraFiles(tc.ctx, files, "pkcs12")
			// The race detector reports this if a writer is still running.
			for _, f := range files {
				clear(f.Data)
			}

			stacks := make([]byte, 1<<20)
			stacks = stacks[:runtime.Stack(stacks, true)]
			for _, stack := range strings.Split(string(stacks), "\n\n") {
				if strings.Contains(stack, "RunWithExtraFiles") && strings.Contains(stack, "Write") {
					t.Errorf("still writing a secret:\n%s", stack)
				}
			}
			if (err != nil) != tc.wantErr {
				t.Errorf("err = %v, want an error: %v", err, tc.wantErr)
			}
			if took := time.Since(start); took > 4*time.Second {
				t.Errorf("returned after %v", took)
			}
		})
	}
}

// docs/INTERNALS.md: the Windows fallback "writes each secret to a temp file
// with 0o600 permissions, rewrites fd:N args to file:<path>, and cleans up".
func TestRewriteArgsWithTempSecretFiles(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("TMP", tmp) // Windows
	args := []string{"pkcs12", "-passin", "fd:3", "-passout", " fd:4 ", "-in", "fd:30", "-name", "xfd:3", "fd:5"}
	original := slices.Clone(args)

	rewritten, cleanup, err := rewriteArgsWithTempSecretFiles(args, []ExtraFile{
		{Data: []byte("key secret")},
		{Data: []byte("pfx secret\n")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(args, original) {
		t.Errorf("the caller's arguments were changed: %v", args)
	}
	if len(rewritten) != len(args) {
		t.Fatalf("got %v", rewritten)
	}

	for i, arg := range rewritten {
		want, isSecret := map[int]string{2: "key secret\n", 4: "pfx secret\n"}[i]
		if !isSecret {
			// Only an argument that is exactly a passed descriptor is rewritten.
			if arg != original[i] {
				t.Errorf("argument %d changed from %q to %q", i, original[i], arg)
			}
			continue
		}
		path, ok := strings.CutPrefix(arg, "file:")
		if !ok || filepath.Dir(path) != tmp {
			t.Errorf("argument %d is %q, want file:<path in the temp directory>", i, arg)
			continue
		}
		if got, _ := os.ReadFile(path); string(got) != want {
			t.Errorf("%s holds %q, want %q", arg, got, want)
		}
		if info, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
			t.Errorf("%s: mode %v, %v", arg, info.Mode(), err)
		}
	}
	if joined := strings.Join(rewritten, "\x00"); strings.Contains(joined, "key secret") || strings.Contains(joined, "pfx secret") {
		t.Errorf("a secret is in the arguments: %v", rewritten)
	}

	cleanup()
	if left := listDir(t, tmp); len(left) != 0 {
		t.Errorf("secret files left after cleanup: %v", left)
	}

	t.Run("nothing to pass", func(t *testing.T) {
		rewritten, cleanup, err := rewriteArgsWithTempSecretFiles(args, nil)
		if err != nil || !slices.Equal(rewritten, args) {
			t.Fatalf("got %v, %v", rewritten, err)
		}
		rewritten[0] = "changed"
		if args[0] != "pkcs12" {
			t.Error("the result shares storage with the caller's arguments")
		}
		cleanup()
		if left := listDir(t, tmp); len(left) != 0 {
			t.Errorf("files were created: %v", left)
		}
	})
}

func TestWithTrailingNewline_NeverChangesTheCallersBytes(t *testing.T) {
	backing := []byte("secret-and-more")
	in := backing[:6] // spare capacity an append would overwrite
	if got := withTrailingNewline(in); string(got) != "secret\n" {
		t.Errorf("got %q", got)
	}
	if string(backing) != "secret-and-more" {
		t.Errorf("the caller's buffer is now %q", backing)
	}
}

func TestOutputExistsError_Message(t *testing.T) {
	for _, tc := range []struct{ path, suggest, want string }{
		{"/c/site.pem", "/c/site-1.pem", "output already exists: /c/site.pem (try: /c/site-1.pem)"},
		{"/c/site.pem", "", "output already exists: /c/site.pem"},
		{"/c/site.pem", "  ", "output already exists: /c/site.pem"},
		{"/c/site.pem", "/c/site.pem", "output already exists: /c/site.pem"},
	} {
		if got := (&OutputExistsError{Path: tc.path, Suggest: tc.suggest}).Error(); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}

func TestNextAvailablePath_IsTheFirstFreeNumberedSibling(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		existing []string
		dest     string
		want     string
	}{
		{nil, "site.pem", "site.pem"},
		{[]string{"site.pem"}, "site.pem", "site-1.pem"},
		{[]string{"site.pem", "site-1.pem", "site-2.pem", "site-4.pem"}, "site.pem", "site-3.pem"},
		{[]string{"bundle"}, "bundle", "bundle-1"},
		{[]string{"a.tar.gz"}, "a.tar.gz", "a.tar-1.gz"},
	} {
		sub := t.TempDir()
		for _, name := range tc.existing {
			write(t, sub, name, nil)
		}
		if got := NextAvailablePath(filepath.Join(sub, tc.dest)); got != filepath.Join(sub, tc.want) {
			t.Errorf("%v: got %q, want %q", tc.existing, filepath.Base(got), tc.want)
		}
	}
	// A directory or a dangling name in the way counts as taken or free by
	// whether something is there.
	if err := os.Mkdir(filepath.Join(dir, "site.pem"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := NextAvailablePath(filepath.Join(dir, "site.pem")); filepath.Base(got) != "site-1.pem" {
		t.Errorf("directory in the way: got %q", got)
	}
}
