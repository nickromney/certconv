package cli

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/nickromney/certconv/internal/cert"
	"github.com/spf13/cobra"
)

// secretFlag is a secret that can be given inline (--name), on stdin
// (--name-stdin), or from a file (--name-file).
type secretFlag struct {
	name  string
	value string
	stdin bool
	file  string
}

// register adds the three flags. shorthand may be empty; what names the secret
// in the stdin/file help text.
func (s *secretFlag) register(cmd *cobra.Command, shorthand, usage, what string) {
	cmd.Flags().StringVarP(&s.value, s.name, shorthand, "", usage)
	cmd.Flags().BoolVar(&s.stdin, s.name+"-stdin", false, "Read "+what+" from stdin")
	cmd.Flags().StringVar(&s.file, s.name+"-file", "", "Read "+what+" from file (use '-' for stdin)")
}

// load resolves the secret from whichever source was given into s.value.
func (s *secretFlag) load(cmd *cobra.Command) error {
	v, err := loadSecret(cmd, s.value, s.stdin, s.file, s.name, s.name+"-stdin", s.name+"-file")
	if err != nil {
		return err
	}
	s.value = v
	return nil
}

// warnIfInline nudges the user when the secret was passed on the command line.
func (s *secretFlag) warnIfInline() {
	if strings.TrimSpace(s.value) != "" && !s.stdin && strings.TrimSpace(s.file) == "" {
		warnInlineSecretFlag(s.name)
	}
}

// fromStdin reports whether the secret will consume stdin.
func (s *secretFlag) fromStdin() bool {
	return s.stdin || strings.TrimSpace(s.file) == "-"
}

// given reports whether any of the secret's flags is on the command line.
func (s *secretFlag) given(cmd *cobra.Command) bool {
	return s.stdin || cmd.Flags().Changed(s.name) || cmd.Flags().Changed(s.name+"-file")
}

func loadSecret(cmd *cobra.Command, value string, fromStdin bool, fromFile string, valueFlag, stdinFlag, fileFlag string) (string, error) {
	specified := 0
	if strings.TrimSpace(value) != "" {
		specified++
	}
	if fromStdin {
		specified++
	}
	if strings.TrimSpace(fromFile) != "" {
		specified++
	}
	if specified > 1 {
		return "", &ExitError{
			Code: 2,
			Msg:  fmt.Sprintf("use only one of --%s, --%s, or --%s", valueFlag, stdinFlag, fileFlag),
		}
	}

	if fromStdin {
		return readSecretFromStdin(cmd, stdinFlag)
	}
	if strings.TrimSpace(fromFile) != "" {
		return readSecretFromFile(cmd, fileFlag, fromFile)
	}
	return value, nil
}

func readSecretFromStdin(cmd *cobra.Command, flagName string) (string, error) {
	// Intentionally gate on the real stdin TTY-ness to avoid accidental hangs.
	// Users should pipe/redirect.
	if isTerminalFn(os.Stdin) {
		return "", &ExitError{Code: 2, Msg: fmt.Sprintf("--%s requires stdin to be piped/redirected", flagName)}
	}

	b, err := io.ReadAll(cmd.InOrStdin())
	if err != nil {
		return "", err
	}
	// Trim only trailing newlines. Do not TrimSpace: passwords may contain spaces.
	s := strings.TrimRight(string(b), "\r\n")
	return s, nil
}

func readSecretFromFile(cmd *cobra.Command, flagName string, path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "-" {
		return readSecretFromStdin(cmd, flagName)
	}
	b, err := cert.ReadInput(path)
	if err != nil {
		return "", err
	}
	// Trim only trailing newlines. Do not TrimSpace: passwords may contain spaces.
	s := strings.TrimRight(string(b), "\r\n")
	return s, nil
}
