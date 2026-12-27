// Package arch holds executable checks for the promises made in SECURITY.md,
// README.md, AGENTS.md and docs/INTERNALS.md that are properties of the whole
// codebase rather than of one function. Each test names the claim it backs.
package arch

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/nickromney/certconv/test/testutil"
)

const module = "github.com/nickromney/certconv"

type sourceFile struct {
	rel  string // slash-separated path from the repo root
	fset *token.FileSet
	ast  *ast.File
}

// productionFiles parses every non-test Go file under cmd/ and internal/: the
// code that ships in the binary.
func productionFiles(t *testing.T) []sourceFile {
	t.Helper()
	root := testutil.RepoRoot(t)
	var files []sourceFile
	for _, top := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			fset := token.NewFileSet()
			parsed, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			files = append(files, sourceFile{rel: filepath.ToSlash(rel), fset: fset, ast: parsed})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(files) < 20 {
		t.Fatalf("found only %d production files; the scan is not looking at the codebase", len(files))
	}
	return files
}

func (f sourceFile) imports() []string {
	var out []string
	for _, spec := range f.ast.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err == nil {
			out = append(out, path)
		}
	}
	return out
}

func (f sourceFile) pos(n ast.Node) string {
	return f.rel + ":" + strconv.Itoa(f.fset.Position(n.Pos()).Line)
}

// eachCall visits every call of the form pkg.Name(...), with the name of the
// top-level function that contains it ("" at package level).
func (f sourceFile) eachCall(visit func(enclosing, pkg, name string, call *ast.CallExpr)) {
	walk := func(enclosing string, root ast.Node) {
		ast.Inspect(root, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			recv := ""
			if ident, ok := sel.X.(*ast.Ident); ok {
				recv = ident.Name
			}
			visit(enclosing, recv, sel.Sel.Name, call)
			return true
		})
	}
	for _, decl := range f.ast.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok {
			walk(fn.Name.Name, fn)
			continue
		}
		walk("", decl)
	}
}

// stringLiterals returns every string literal in the file with its position.
func (f sourceFile) stringLiterals() map[string]string {
	out := map[string]string{}
	ast.Inspect(f.ast, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		if value, err := strconv.Unquote(lit.Value); err == nil {
			out[value] = f.pos(lit)
		}
		return true
	})
	return out
}

// nonStandardDeps lists every package outside the standard library that pkg
// depends on, directly or through another package.
func nonStandardDeps(t *testing.T, pkg string) []string {
	t.Helper()
	return goList(t, "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", pkg)
}

func goList(t *testing.T, args ...string) []string {
	t.Helper()
	cmd := exec.Command("go", append([]string{"list"}, args...)...)
	cmd.Dir = testutil.RepoRoot(t)
	out, err := cmd.Output()
	if err != nil {
		stderr := ""
		if exit, ok := err.(*exec.ExitError); ok {
			stderr = string(exit.Stderr)
		}
		t.Fatalf("go list %v: %v\n%s", args, err, stderr)
	}
	lines := strings.Fields(string(out))
	if len(lines) == 0 {
		t.Fatalf("go list %v printed nothing", args)
	}
	return lines
}

// SECURITY.md: "It does not make network connections".
// README.md: "What it does not do: talk to remote services".
func TestTheBinaryHasNoNetworkClient(t *testing.T) {
	// crypto/x509 pulls in net, net/netip and net/url for address and URI
	// types. Nothing that can speak a protocol may be linked in.
	allowed := []string{"net", "net/netip", "net/url"}
	for _, dep := range goList(t, "-deps", "./cmd/certconv") {
		network := dep == "net" || strings.HasPrefix(dep, "net/") ||
			dep == "crypto/tls" || strings.HasPrefix(dep, "golang.org/x/net") ||
			strings.HasPrefix(dep, "google.golang.org/grpc")
		if network && !slices.Contains(allowed, dep) {
			t.Errorf("cmd/certconv links network package %s", dep)
		}
	}

	// First-party code must not use even the address-level packages: it has
	// no reason to name a host.
	for _, file := range productionFiles(t) {
		for _, imp := range file.imports() {
			if imp == "net" || strings.HasPrefix(imp, "net/") || imp == "crypto/tls" {
				t.Errorf("%s imports %s", file.rel, imp)
			}
		}
	}

	// The engine shells out to openssl, which has network-capable modes.
	for _, file := range productionFiles(t) {
		if !strings.HasPrefix(file.rel, "internal/cert/") {
			continue
		}
		for literal, pos := range file.stringLiterals() {
			switch literal {
			case "s_client", "s_server", "s_time", "ocsp", "-CRL_download", "-crl_download":
				t.Errorf("%s: openssl argument %q can open a network connection", pos, literal)
			}
		}
	}
}

// SECURITY.md: "It does not generate new certificates or keys".
// README.md: "What it does not do: generate new certificates".
func TestNothingGeneratesKeysOrCertificates(t *testing.T) {
	for _, file := range productionFiles(t) {
		for _, imp := range file.imports() {
			// Generating key material needs a randomness source; nothing else
			// in a converter does.
			if imp == "crypto/rand" || imp == "math/rand" || imp == "math/rand/v2" {
				t.Errorf("%s imports %s", file.rel, imp)
			}
		}
		file.eachCall(func(_, _, name string, call *ast.CallExpr) {
			switch name {
			case "GenerateKey", "CreateCertificate", "CreateCertificateRequest", "CreateRevocationList":
				t.Errorf("%s: call to %s", file.pos(call), name)
			}
		})
		if !strings.HasPrefix(file.rel, "internal/cert/") {
			continue
		}
		for literal, pos := range file.stringLiterals() {
			switch literal {
			case "req", "genrsa", "genpkey", "gendsa", "ecparam", "dsaparam":
				t.Errorf("%s: openssl argument %q generates key material or certificates", pos, literal)
			}
		}
	}
}

// SECURITY.md: "It does not modify existing files (all outputs use
// exclusive-create)". docs/INTERNALS.md, "Atomic no-overwrite file output".
//
// The behaviour is tested per operation in internal/cert; this closes the
// other door, a new write that goes around writeFileExclusive and
// commitTempFile.
func TestNoWriteCanReplaceAnExistingFile(t *testing.T) {
	// os.WriteFile truncates an existing file. These two functions write only
	// to a path they have just created themselves.
	writeFileAllowed := map[string]string{
		"internal/cert/convert.go:fillTempFile": "writes the temp file its caller made with newTempPath",
		"internal/cert/certs.go:viaPEMFile":     "writes inside a directory viaTempDir made with os.MkdirTemp",
	}
	used := map[string]bool{}

	for _, file := range productionFiles(t) {
		for _, imp := range file.imports() {
			if imp == "io/ioutil" {
				t.Errorf("%s imports io/ioutil, whose WriteFile truncates", file.rel)
			}
		}
		file.eachCall(func(enclosing, pkg, name string, call *ast.CallExpr) {
			if pkg != "os" {
				return
			}
			switch name {
			case "Create", "Rename", "Truncate", "Symlink":
				t.Errorf("%s: os.%s can replace an existing file", file.pos(call), name)
			case "WriteFile":
				key := file.rel + ":" + enclosing
				if _, ok := writeFileAllowed[key]; !ok {
					t.Errorf("%s: os.WriteFile in %s truncates an existing file; use writeFileExclusive", file.pos(call), enclosing)
				}
				used[key] = true
			case "OpenFile":
				flags := map[string]bool{}
				ast.Inspect(call, func(n ast.Node) bool {
					if sel, ok := n.(*ast.SelectorExpr); ok {
						flags[sel.Sel.Name] = true
					}
					return true
				})
				if !flags["O_EXCL"] || !flags["O_CREATE"] {
					t.Errorf("%s: os.OpenFile without O_CREATE|O_EXCL", file.pos(call))
				}
				if flags["O_TRUNC"] || flags["O_APPEND"] {
					t.Errorf("%s: os.OpenFile with O_TRUNC or O_APPEND", file.pos(call))
				}
			}
		})
	}
	for key := range writeFileAllowed {
		if !used[key] {
			t.Errorf("allowance for %s is unused; remove it", key)
		}
	}
}

// docs/INTERNALS.md: "certconv never writes the config file" and the config
// parser works "without importing a YAML library".
// SECURITY.md: "It does not store or transmit credentials".
func TestConfigPackageOnlyReadsAndHasNoDependencies(t *testing.T) {
	seen := 0
	for _, file := range productionFiles(t) {
		if !strings.HasPrefix(file.rel, "internal/config/") {
			continue
		}
		seen++
		file.eachCall(func(_, pkg, name string, call *ast.CallExpr) {
			if pkg != "os" {
				return
			}
			switch name {
			case "WriteFile", "Create", "OpenFile", "Rename", "Truncate", "Mkdir", "MkdirAll",
				"CreateTemp", "MkdirTemp", "Remove", "RemoveAll", "Link", "Symlink", "Chmod":
				t.Errorf("%s: internal/config calls os.%s; it must only read", file.pos(call), name)
			}
		})
	}
	if seen == 0 {
		t.Fatal("no files found under internal/config")
	}

	for _, dep := range nonStandardDeps(t, "./internal/config") {
		if dep != module+"/internal/config" {
			t.Errorf("internal/config depends on %s; it must use the standard library only", dep)
		}
	}
}

// docs/INTERNALS.md: "cert has no knowledge of the CLI or TUI. cli and tui
// both depend on cert and config, but never on each other."
//
// depguard (.golangci.yml) rejects the direct import. This also rejects the
// indirect one, where a package in between hides the dependency.
func TestLayeringHoldsThroughIndirectImports(t *testing.T) {
	rules := []struct {
		pkg       string
		forbidden []string
	}{
		{"./internal/cert", []string{
			module + "/internal/cli", module + "/internal/tui", module + "/internal/config",
			"github.com/charmbracelet/", "github.com/spf13/cobra",
		}},
		{"./internal/config", []string{
			module + "/internal/cli", module + "/internal/tui",
			"github.com/charmbracelet/", "github.com/spf13/cobra",
		}},
		{"./internal/cli", []string{module + "/internal/tui"}},
		{"./internal/tui", []string{module + "/internal/cli"}},
	}
	for _, rule := range rules {
		for _, dep := range nonStandardDeps(t, rule.pkg) {
			for _, forbidden := range rule.forbidden {
				if dep == forbidden || strings.HasPrefix(dep, forbidden) {
					t.Errorf("%s depends on %s", rule.pkg, dep)
				}
			}
		}
	}
}

// docs/INTERNALS.md, "Untrusted text": the CLI prints for people only through the
// helpers in output.go, which make text safe for a terminal. A command that
// printed a name directly would go around them.
func TestTheCLIPrintsOnlyThroughItsSafeHelpers(t *testing.T) {
	seen := 0
	for _, file := range productionFiles(t) {
		if !strings.HasPrefix(file.rel, "internal/cli/") || file.rel == "internal/cli/output.go" {
			continue
		}
		file.eachCall(func(enclosing, pkg, name string, call *ast.CallExpr) {
			// Also cobra's cmd.Println and a writer's own Write.
			if !strings.HasPrefix(name, "Fprint") && !strings.HasPrefix(name, "Print") && !strings.HasPrefix(name, "Write") {
				return
			}
			seen++
			switch {
			case pkg == "fmt" && name == "Fprintln" && len(call.Args) == 1: // a blank line
			case enclosing == "warnInlineSecretFlag": // prints a flag's name
			case enclosing == "runQuickDER": // raw DER, never to a terminal
			default:
				t.Errorf("%s: %s prints with %s.%s; use kv, printBlock or another helper in output.go", file.pos(call), enclosing, pkg, name)
			}
		})
	}
	if seen == 0 {
		t.Fatal("found no printing in internal/cli; the scan is not looking at the code")
	}
}

// docs/INTERNALS.md: "Passwords are never passed via CLI arguments."
//
// internal/cert proves this per operation with a recording executor; this
// rejects the argument form itself wherever openssl is driven from.
func TestNoPassphraseIsBuiltIntoAnArgument(t *testing.T) {
	for _, file := range productionFiles(t) {
		if !strings.HasPrefix(file.rel, "internal/cert/") && !strings.HasPrefix(file.rel, "internal/cli/") {
			continue
		}
		for literal, pos := range file.stringLiterals() {
			trimmed := strings.TrimSpace(literal)
			if strings.HasPrefix(trimmed, "pass:") || strings.HasPrefix(trimmed, "env:") {
				t.Errorf("%s: %q puts a passphrase in argv or the environment; pass it with fdArg", pos, literal)
			}
		}
	}
}

// The linker ignores -X for a variable that does not exist, so a wrong name
// in the release config would ship binaries that report version "dev".
func TestGoReleaserSetsVariablesThatExist(t *testing.T) {
	root := testutil.RepoRoot(t)
	main, err := parser.ParseFile(token.NewFileSet(), filepath.Join(root, "cmd", "certconv", "main.go"), nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var declared []string
	for _, decl := range main.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR {
			continue
		}
		for _, spec := range gen.Specs {
			for _, name := range spec.(*ast.ValueSpec).Names {
				declared = append(declared, name.Name)
			}
		}
	}

	config, err := os.ReadFile(filepath.Join(root, ".goreleaser.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var set []string
	for _, match := range regexp.MustCompile(`-X main\.(\w+)=`).FindAllStringSubmatch(string(config), -1) {
		set = append(set, match[1])
	}
	for _, name := range set {
		if !slices.Contains(declared, name) {
			t.Errorf(".goreleaser.yaml sets main.%s, which cmd/certconv/main.go does not declare (it has %v)", name, declared)
		}
	}
	for _, name := range []string{"Version", "BuildTime", "GitCommit"} {
		if !slices.Contains(set, name) {
			t.Errorf(".goreleaser.yaml does not set main.%s", name)
		}
	}
}
