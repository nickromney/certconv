package arch

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/nickromney/certconv/test/testutil"
)

func repoFile(t *testing.T, elem ...string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(append([]string{testutil.RepoRoot(t)}, elem...)...))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// README.md, "Development": local builds, release builds and Docker use the
// same Go patch. Go's version decides which standard-library security fixes a
// binary carries, and how crypto/x509 words a name, so a release built with
// another one is not the program that was tested here.
func TestEveryBuildUsesTheSameGoPatch(t *testing.T) {
	const version = `(\d+\.\d+\.\d+)`
	pins := map[string]string{
		"go.mod":                        `(?m)^go ` + version + `$`,
		"mise.toml":                     `(?m)^go = "` + version + `"$`,
		"Dockerfile":                    `(?m)^FROM golang:` + version + `-alpine `,
		".github/workflows/release.yml": `(?m)^\s*go-version: "` + version + `"$`,
		"README.md":                     `pins Go ` + version + `,`,
	}
	found := map[string][]string{}
	for file, pattern := range pins {
		matches := regexp.MustCompile(pattern).FindAllStringSubmatch(repoFile(t, filepath.FromSlash(file)), -1)
		if len(matches) == 0 {
			t.Errorf("%s has no Go version matching %s", file, pattern)
		}
		for _, m := range matches {
			found[m[1]] = append(found[m[1]], file)
		}
	}
	if len(found) > 1 {
		t.Errorf("builds use different Go versions: %v", found)
	}
}
