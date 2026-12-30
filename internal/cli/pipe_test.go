//go:build !windows

package cli

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nickromney/certconv/internal/cert"
	"github.com/nickromney/certconv/test/testutil"
)

// pipeWith makes a named pipe that gives data to the first reader. Whoever opens
// it a second time waits for good.
func pipeWith(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("no named pipes here: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if w, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
			_, _ = w.Write(data)
			_ = w.Close()
		}
	}()
	t.Cleanup(func() {
		if r, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0); err == nil {
			<-done
			_ = r.Close()
		}
	})
}

// Every file a command takes may come from a pipe, such as "<(cat ca.pem)". The
// answer, the output files and the notices are the same as for a file.
func TestEveryInputMayBeAPipe(t *testing.T) {
	a, b := testutil.MakeCertPair(t), testutil.MakeCertPair(t)
	src := t.TempDir()
	in := func(name string) string { return filepath.Join(src, name) }
	join := func(paths ...string) (all []byte) {
		for _, p := range paths {
			all = append(all, readFile(t, p)...)
		}
		return all
	}
	writeFile(t, in("cert.pem"), join(a.CertPath, b.CertPath))
	writeFile(t, in("key.pem"), join(a.KeyPath, b.KeyPath))
	writeFile(t, in("ca.pem"), join(b.CertPath, a.CertPath, b.CertPath))
	writeFile(t, in("pw"), []byte("secret\n"))
	block, _ := pem.Decode(readFile(t, a.CertPath))
	writeFile(t, in("ca.der"), block.Bytes)
	for _, args := range [][]string{
		{"to-pfx", in("cert.pem"), in("key.pem"), in("x.pfx"), "--password", "secret"},
		{"to-der", in("key.pem"), in("key.der"), "--key"},
		{"to-base64", in("cert.pem"), in("x.b64")},
	} {
		if _, _, err := runCLI(t, "", args...); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("openssl", "crl2pkcs7", "-nocrl", "-certfile", in("cert.pem"), "-out", in("x.p7b")).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}

	// The names of the inputs stand for their paths, and OUT for an output.
	for _, line := range []string{
		"show cert.pem", "show --json key.pem", "show x.pfx --password-file pw", "show x.p7b", "show ca.der",
		"show-full cert.pem", "show-full ca.der", "show-full x.pfx --password-file pw", "cert.pem", "x.p7b",
		"-d cert.pem", "-d key.pem", "-d ca.der", "-d x.pfx --password-file pw", "-d x.b64",
		"verify cert.pem ca.pem", "verify cert.pem ca.der", "verify ca.der cert.pem",
		"match cert.pem key.pem", "match ca.der key.pem", "expiry cert.pem", "expiry ca.der", "chain cert.pem", "lint cert.pem",
		"to-pfx cert.pem key.pem OUT --ca ca.pem --password-file pw",
		"from-pfx x.pfx OUT --password-file pw", "from-p7b x.p7b OUT",
		"to-der cert.pem OUT", "to-der key.pem OUT --key", "from-der ca.der OUT", "from-der key.der OUT --key",
		"to-base64 cert.pem OUT", "from-base64 x.b64 OUT",
		"combine cert.pem key.pem OUT --ca ca.pem",
	} {
		t.Run(line, func(t *testing.T) {
			run := func(piped bool) (string, map[string][]byte) {
				dir := t.TempDir()
				var args []string
				for _, word := range strings.Fields(line) {
					data, err := os.ReadFile(in(word))
					switch {
					case word == "OUT":
						word = filepath.Join(dir, word)
					case err != nil:
					case piped:
						word = filepath.Join(dir, word)
						pipeWith(t, word, data)
					default:
						word = writeFile(t, filepath.Join(dir, word), data)
					}
					args = append(args, word)
				}
				type result struct {
					out string
					err error
				}
				done := make(chan result, 1)
				go func() {
					stdout, stderr, err := runCLI(t, "", args...)
					done <- result{stdout + stderr, err}
				}()
				select {
				case r := <-done:
					// lint and the first verify answer no, which is an error too.
					if r.err != nil && (exitCode(r.err) != 1 || slices.Contains(args, filepath.Join(dir, "OUT"))) {
						t.Fatalf("piped %v: %v", piped, r.err)
					}
					return strings.ReplaceAll(fmt.Sprintln(r.out, r.err), dir, "DIR"), outputsIn(t, dir)
				case <-time.After(20 * time.Second):
					t.Fatal("still waiting: an input is read a second time")
				}
				return "", nil
			}
			wantText, wantFiles := run(false)
			text, files := run(true)
			if text != wantText {
				t.Errorf("from pipes:\n%s\nfrom files:\n%s", text, wantText)
			}
			// openssl makes every PFX anew, so the certificates are compared.
			if !maps.EqualFunc(files, wantFiles, func(x, y []byte) bool {
				return bytes.Equal(x, y) || strings.HasPrefix(line, "to-pfx") && slices.Equal(pfxCerts(t, x), pfxCerts(t, y))
			}) {
				t.Errorf("the outputs differ")
			}
		})
	}
}

// outputsIn returns what a command left in dir at OUT, a file or a folder.
func outputsIn(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	paths, _ := filepath.Glob(filepath.Join(dir, "OUT", "*"))
	if info, err := os.Stat(filepath.Join(dir, "OUT")); err == nil && !info.IsDir() {
		paths = []string{filepath.Join(dir, "OUT")}
	}
	for _, path := range paths {
		files[filepath.Base(path)] = readFile(t, path)
	}
	return files
}

func pfxCerts(t *testing.T, pfx []byte) (certs []string) {
	t.Helper()
	_, all, err := cert.ParsePFXCertificates(pfx, "secret")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range all {
		certs = append(certs, string(c.Raw))
	}
	return certs
}

// Two options may name the same pipe, for a file that holds both.
func TestOnePipeForTwoInputs(t *testing.T) {
	pair := testutil.MakeCertPair(t)
	dir := t.TempDir()
	both := filepath.Join(dir, "both.pem")
	pipeWith(t, both, append(readFile(t, pair.CertPath), readFile(t, pair.KeyPath)...))
	if _, _, err := runCLI(t, "", "match", both, both); err != nil {
		t.Error(err)
	}
}
