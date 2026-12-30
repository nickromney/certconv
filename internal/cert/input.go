package cert

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// A pipe, such as /dev/stdin or a shell's <(command), can be read only once, and
// a command looks at its files several times: for their type, to check them, to
// use them and to tell what was left out. So everything that reads an input goes
// through here, and what came out of a pipe is kept for the next reader. A
// regular file is read again, since the terminal app runs for long enough to see
// one change.

type pipeContents struct {
	once sync.Once
	data []byte
	err  error
}

var pipes sync.Map // from path to *pipeContents

// ReadInput is os.ReadFile, except that a pipe gives the same bytes every time.
func ReadInput(path string) ([]byte, error) {
	if !readsOnce(path) {
		return os.ReadFile(path)
	}
	v, _ := pipes.LoadOrStore(pipeKey(path), &pipeContents{})
	p := v.(*pipeContents)
	p.once.Do(func() { p.data, p.err = readPipe(path) })
	return bytes.Clone(p.data), p.err
}

// readPipe reads an open descriptor as it is. Opening it by its name fails now and
// then on macOS, with "Bad file descriptor".
func readPipe(path string) ([]byte, error) {
	n, ok := descriptor(path)
	if !ok {
		return os.ReadFile(path)
	}
	f := os.Stdin
	if n != 0 {
		f = os.NewFile(uintptr(n), path)
		defer func() { _ = f.Close() }()
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return data, nil
}

// descriptor returns N for /dev/fd/N, and 0 for /dev/stdin.
func descriptor(path string) (int, bool) {
	path = filepath.Clean(path)
	if path == "/dev/stdin" {
		return 0, true
	}
	number, ok := strings.CutPrefix(path, "/dev/fd/")
	n, err := strconv.Atoi(number)
	return n, ok && err == nil && n >= 0
}

// StatInput is os.Stat, except that it takes a descriptor, such as /dev/fd/63, to
// be a file without asking. That is asking by name too.
func StatInput(path string) (isDir bool, err error) {
	if _, ok := descriptor(path); ok {
		return false, nil
	}
	info, err := os.Stat(path)
	return err == nil && info.IsDir(), err
}

// openInput is os.Open to go with ReadInput.
func openInput(path string) (io.ReadCloser, error) {
	if !readsOnce(path) {
		return os.Open(path)
	}
	data, err := ReadInput(path)
	return io.NopCloser(bytes.NewReader(data)), err
}

// readsOnce reports whether reading the file at path uses it up. On macOS that
// goes for a regular file too when it is opened as /dev/stdin.
func readsOnce(path string) bool {
	if _, ok := descriptor(path); ok {
		return true
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && !info.Mode().IsRegular()
}

// pipeKey is one name for a pipe that may be given under two.
func pipeKey(path string) string {
	if n, ok := descriptor(path); ok {
		return fmt.Sprint("/dev/fd/", n)
	}
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}

// input is a file whose contents have been read, for the steps of a conversion
// that must all be about the same bytes.
type input struct {
	path string
	data []byte
}

func readInput(path string) (input, error) {
	data, err := ReadInput(path)
	return input{path, data}, err
}

// forOpenSSL is how openssl is to read the whole file at path: by its name or, if
// it can be read only once, on standard input.
func forOpenSSL(path string) (certInput, error) {
	if !readsOnce(path) {
		return certInput{args: []string{"-in", path}}, nil
	}
	data, err := ReadInput(path)
	return certInput{files: []ExtraFile{{Data: data, Stdin: true}}}, err
}
