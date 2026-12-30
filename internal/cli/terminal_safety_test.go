package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode"

	"github.com/nickromney/certconv/internal/cert"
)

const hostileText = "\x1b]0;PWNED\x07\x1b[2J\u009b31m\u202e\r\n\tx"

// hostileExec stands in for an openssl whose every answer repeats text from the
// file it was given.
type hostileExec struct{ fail bool }

func (h hostileExec) Run(ctx context.Context, args ...string) ([]byte, []byte, error) {
	return h.RunWithExtraFiles(ctx, nil, args...)
}

func (h hostileExec) RunWithExtraFiles(_ context.Context, _ []cert.ExtraFile, args ...string) ([]byte, []byte, error) {
	out := []byte("subject=CN=" + hostileText + "\nissuer=" + hostileText + "\nnotAfter=" + hostileText + "\n")
	if h.fail {
		return out, []byte("stdin: cannot read " + hostileText), errors.New("exit status 1")
	}
	if args[0] == "pkcs7" {
		out = append(out, "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n"...)
	}
	return out, nil, nil
}

// File names, certificate fields and openssl's messages come from whoever made
// the file. No command may pass their control characters to the terminal.
func TestCommandsCannotSendControlSequencesToTheTerminal(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "dir"+hostileText)
	if err := os.MkdirAll(filepath.Join(dir, "sub"+hostileText), 0o755); err != nil {
		t.Skipf("this filesystem refuses such a name: %v", err)
	}
	file := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixedCert(t)})
	good := file("a"+hostileText+".pem", certPEM)
	odd := file("b"+hostileText+".p7b", []byte("only openssl reads this"))
	missing := filepath.Join(dir, "missing.pem")

	styling := regexp.MustCompile("\x1b\\[[0-9;]*m")
	for label, tc := range map[string]struct {
		args []string
		fail bool // openssl fails
		json bool
	}{
		"directory":           {args: []string{dir}},
		"file":                {args: []string{good}},
		"show":                {args: []string{"show", odd}},
		"show, failing":       {args: []string{"show", odd}, fail: true},
		"show, missing":       {args: []string{"show", missing}},
		"show, json":          {args: []string{"show", "--json", odd}, json: true},
		"show-full":           {args: []string{"show-full", odd}},
		"verify, failing":     {args: []string{"verify", good, good}, fail: true},
		"verify, json":        {args: []string{"verify", "--json", good, good}, fail: true, json: true},
		"expiry":              {args: []string{"expiry", good}},
		"to-der":              {args: []string{"to-der", good, filepath.Join(dir, "out.der")}},
		"to-der, json":        {args: []string{"to-der", "--json", good, filepath.Join(dir, "out2.der")}, json: true},
		"to-der, exists":      {args: []string{"to-der", good, good}},
		"lint, not a cert":    {args: []string{"lint", odd}},
		"unknown subcommand":  {args: []string{"show", "--" + hostileText}},
		"local-ca, directory": {args: []string{"local-ca", "--dir", dir}},
	} {
		t.Run(label, func(t *testing.T) {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			t.Setenv("PATH", t.TempDir()) // no mkcert
			var out, errOut bytes.Buffer
			root := NewRootCmd(cert.NewEngine(hostileExec{fail: tc.fail}), nil, BuildInfo{Version: "test"})
			root.SetOut(&out)
			root.SetErr(&errOut)
			root.SetArgs(tc.args)
			if err := root.Execute(); err != nil {
				PrintError(&errOut, err)
			}

			printed := out.String() + errOut.String()
			if strings.TrimSpace(printed) == "" {
				t.Fatal("printed nothing")
			}
			for _, r := range styling.ReplaceAllString(printed, "") {
				if r != '\n' && r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r)) {
					t.Fatalf("%q reaches the terminal:\n%q", r, printed)
				}
			}
			if tc.json {
				var value map[string]any
				if err := json.Unmarshal(out.Bytes(), &value); err != nil {
					t.Fatalf("not JSON: %v\n%s", err, out.String())
				}
				lossless := false
				for _, v := range value {
					s, _ := v.(string)
					lossless = lossless || strings.Contains(s, "\x1b]0;PWNED\x07\x1b[2J\u009b31m\u202e")
				}
				if !lossless {
					t.Errorf("no field has the original text: %q", value)
				}
			}
		})
	}
}

// A line of output is one line: a name with a newline in it must not be able to
// print a line that looks like certconv's own.
func TestANameCannotAddALineOfOutput(t *testing.T) {
	var out bytes.Buffer
	saveOutputOptions(t)
	setOutputOptions(&out, &out, outputOptions{unicode: true})
	name := "x\n  Status: valid"
	for label, print := range map[string]func(){
		"kv": func() { kv("File", name) }, "kv without a key": func() { kv("", name) },
		"info": func() { info(name) }, "success": func() { success(name) }, "warn": func() { warn(name) },
		"errMsg": func() { errMsg(name) }, "step": func() { step(name) },
	} {
		out.Reset()
		print()
		if got := strings.Count(out.String(), "\n"); got != 1 {
			t.Errorf("%s printed %d lines: %q", label, got, out.String())
		}
	}

	// ASCII output stays ASCII.
	setOutputOptions(&out, &out, outputOptions{})
	out.Reset()
	kv("File", "a\x1bb")
	if got := out.String(); got != "  File: a?b\n" {
		t.Errorf("got %q", got)
	}
}

// DER is whatever bytes the file holds, so it goes to a file or a pipe and
// never to a terminal.
func TestQuickDER_RefusesATerminal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixedCert(t)})
	if err := os.WriteFile(path, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, terminal := range []bool{true, false} {
		stdout, err := os.Create(filepath.Join(t.TempDir(), "stdout"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = stdout.Close() }()
		old := isTerminalFn
		t.Cleanup(func() { isTerminalFn = old })
		isTerminalFn = func(f *os.File) bool { return terminal && f == stdout }

		root := NewRootCmd(cert.NewDefaultEngine(), nil, BuildInfo{})
		root.SetOut(stdout)
		root.SetArgs([]string{path, "--der"})
		err = root.Execute()
		info, statErr := stdout.Stat()
		if statErr != nil {
			t.Fatal(statErr)
		}
		if terminal {
			if code, _, ok := ExitCode(err); !ok || code != 2 || !strings.Contains(err.Error(), "terminal") || info.Size() != 0 {
				t.Errorf("terminal: err %v, %d bytes written", err, info.Size())
			}
		} else if err != nil || info.Size() == 0 {
			t.Errorf("redirected: err %v, %d bytes written", err, info.Size())
		}
	}
}

func saveOutputOptions(t *testing.T) {
	t.Helper()
	stdout, stderr, opt := outStdout, outStderr, outOpt
	t.Cleanup(func() { outStdout, outStderr, outOpt = stdout, stderr, opt })
}
