//go:build !windows

package cert

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// An openssl killed halfway has not finished its answer.
func TestVerifyChain_WhenOpenSSLIsKilled(t *testing.T) {
	p := newPKI(t)
	killed := exec.Command("sh", "-c", "kill -9 $$").Run()
	fake := &scriptedExecutor{answer: func([]string) (string, string, error) { return "", "stdin: CN = x\n", killed }}
	if got, err := NewEngine(fake).VerifyChain(context.Background(), p.leafPath, p.rootPath); err == nil {
		t.Errorf("got %+v", got)
	}
}

// A descriptor is read as it is and never by name, and under each of its names.
func TestReadInput_Descriptors(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	_, _ = w.WriteString("once")
	_ = w.Close()
	fd, err := syscall.Dup(int(r.Fd())) // ReadInput closes it
	if err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/dev/fd/%d", fd)
	for _, name := range []string{path, path, "/dev/fd/../fd/" + filepath.Base(path)} {
		if data, err := ReadInput(name); err != nil || string(data) != "once" {
			t.Errorf("%s: got %q, %v", name, data, err)
		}
		if isDir, err := StatInput(name); isDir || err != nil {
			t.Errorf("%s: folder %v, %v", name, isDir, err)
		}
	}
	for path, want := range map[string]int{"/dev/stdin": 0, "/dev/fd/0": 0, "/dev/fd/63": 63, "/dev/fd/x": -1, "/dev/fd/-1": -1, "/dev/null": -1, "63": -1} {
		if n, ok := descriptor(path); ok != (want >= 0) || ok && n != want {
			t.Errorf("%s: got %d, %v", path, n, ok)
		}
	}
	if data, err := ReadInput("/dev/fd/9999"); err == nil {
		t.Errorf("no such descriptor: got %q", data)
	}
	if isDir, err := StatInput(filepath.Join(t.TempDir(), "missing")); isDir || err == nil {
		t.Errorf("a missing file: got %v, %v", isDir, err)
	}
	if isDir, err := StatInput(t.TempDir()); !isDir || err != nil {
		t.Errorf("a folder: got %v, %v", isDir, err)
	}
}
