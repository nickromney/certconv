package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/nickromney/certconv/internal/cert"
	"github.com/nickromney/certconv/internal/safetext"
	"github.com/spf13/cobra"
)

type outputOptions struct {
	color   bool
	unicode bool
	quiet   bool
}

var (
	outStdout io.Writer = os.Stdout
	outStderr io.Writer = os.Stderr
	outOpt              = outputOptions{color: true, unicode: true}
)

func setOutputOptions(stdout, stderr io.Writer, opt outputOptions) {
	if stdout != nil {
		outStdout = stdout
	}
	if stderr != nil {
		outStderr = stderr
	}
	outOpt = opt
}

func colorSeq(s string) string {
	if !outOpt.color {
		return ""
	}
	return s
}

func sym(unicode, ascii string) string {
	if outOpt.unicode {
		return unicode
	}
	return ascii
}

// The functions below are the only ones that print for people. Each makes its
// text safe for a terminal, because names, certificate fields and openssl's
// messages come from whoever made the file.

// line is safetext.Line, in ASCII if the output is.
func line(s string) string {
	return asciiMark(safetext.Line(s))
}

func asciiMark(s string) string {
	if outOpt.unicode {
		return s
	}
	return strings.ReplaceAll(s, "\ufffd", "?")
}

// printBlock prints text that has lines of its own.
func printBlock(s string) {
	fmt.Fprint(outStdout, asciiMark(safetext.Block(s)))
}

// PrintError reports the error a command ended with.
func PrintError(w io.Writer, err error) {
	fmt.Fprintf(w, "Error: %s\n", asciiMark(safetext.Block(err.Error())))
}

func info(msg string) {
	if outOpt.quiet {
		return
	}
	fmt.Fprintf(outStdout, "%si%s  %s\n", colorSeq("\033[0;34m"), colorSeq("\033[0m"), line(msg))
}

func success(msg string) {
	if outOpt.quiet {
		return
	}
	g := sym("✓", "OK")
	fmt.Fprintf(outStdout, "%s%s%s  %s\n", colorSeq("\033[0;32m"), g, colorSeq("\033[0m"), line(msg))
}

func warn(msg string) {
	if outOpt.quiet {
		return
	}
	g := sym("!", "WARN")
	fmt.Fprintf(outStdout, "%s%s%s  %s\n", colorSeq("\033[0;33m"), g, colorSeq("\033[0m"), line(msg))
}

// notice is warn on stderr, for a command whose stdout is data and for telling
// what a conversion left out.
func notice(msg string) {
	if outOpt.quiet {
		return
	}
	fmt.Fprintf(outStderr, "%s%s%s  %s\n", colorSeq("\033[0;33m"), sym("!", "WARN"), colorSeq("\033[0m"), line(msg))
}

// noticeLeftOut says so when only the first certificate or private key in the
// file at path was converted, because the output has room for one.
func noticeLeftOut(path string, isKey bool) {
	count, what := cert.CountCerts(path), "certificates"
	if isKey {
		count, what = cert.CountKeys(path), "private keys"
	}
	if count > 1 {
		notice(fmt.Sprintf("%s holds %d %s; only the first usable one was converted", path, count, what))
	}
}

// noticeNotCopied names the private keys and other blocks that combine found and
// left out.
func noticeNotCopied(certPath, keyPath, caPath string) {
	if n := cert.CountKeys(keyPath); n > 1 {
		notice(fmt.Sprintf("%s holds %d private keys; only the first usable one was copied", keyPath, n))
	}
	for _, path := range []string{certPath, caPath} {
		if path != "" && path != keyPath && cert.CountKeys(path) > 0 {
			notice(fmt.Sprintf("%s also holds a private key, which was not copied", path))
		}
	}
	paths := []string{certPath, keyPath, caPath}
	for i, path := range paths {
		if path == "" || slices.Contains(paths[:i], path) {
			continue
		}
		if labels := cert.OtherBlocks(path); len(labels) > 0 {
			notice(fmt.Sprintf("%s also holds other blocks (%s), which were not copied", path, strings.Join(labels, ", ")))
		}
	}
}

func errMsg(msg string) {
	g := sym("x", "ERR")
	fmt.Fprintf(outStderr, "%s%s%s  %s\n", colorSeq("\033[0;31m"), g, colorSeq("\033[0m"), line(msg))
}

func step(msg string) {
	if outOpt.quiet {
		return
	}
	g := sym("→", ">")
	fmt.Fprintf(outStdout, "%s%s%s  %s\n", colorSeq("\033[0;90m"), g, colorSeq("\033[0m"), line(msg))
}

func kv(key, value string) {
	kvStyled(key, line(value))
}

// kvStyled is kv for a value the program styled itself, which is printed as is.
func kvStyled(key, value string) {
	key = strings.TrimSpace(key)
	if key == "" {
		fmt.Fprintf(outStdout, "  %s\n", value)
		return
	}
	fmt.Fprintf(outStdout, "  %s%s:%s %s\n", colorSeq("\033[1m"), key, colorSeq("\033[0m"), value)
}

func writeJSON(cmd *cobra.Command, v any) error {
	return encodeJSON(cmd, v, "")
}

func writeJSONIndent(cmd *cobra.Command, v any) error {
	return encodeJSON(cmd, v, "  ")
}

func encodeJSON(cmd *cobra.Command, v any, indent string) error {
	var doc bytes.Buffer
	enc := json.NewEncoder(&doc)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", indent)
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := cmd.OutOrStdout().Write(safetext.JSON(doc.Bytes()))
	return err
}

// writeJSONVerdict writes v, then exits 1 silently when the check did not pass.
func writeJSONVerdict(cmd *cobra.Command, v any, ok bool) error {
	if err := writeJSON(cmd, v); err != nil {
		return err
	}
	if !ok {
		return &ExitError{Code: 1, Silent: true}
	}
	return nil
}

// reportCreated announces a single output file in JSON or human form.
func reportCreated(cmd *cobra.Command, jsonOut bool, output string) error {
	if jsonOut {
		return writeJSON(cmd, struct {
			Output string `json:"output"`
		}{Output: output})
	}
	success("Created: " + output)
	return nil
}
