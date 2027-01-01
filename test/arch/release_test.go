package arch

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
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

// A tag can be moved to other code after it was reviewed. The release workflow
// can write to the repository, so it names each action by commit.
func TestReleaseWorkflowPinsActionsByCommit(t *testing.T) {
	uses := regexp.MustCompile(`(?m)^\s*(?:- )?uses:\s*(.+)$`).FindAllStringSubmatch(repoFile(t, ".github", "workflows", "release.yml"), -1)
	if len(uses) == 0 {
		t.Fatal("found no actions in the release workflow")
	}
	pinned := regexp.MustCompile(`^[\w.-]+/[\w./-]+@[0-9a-f]{40}\s+# v\d+\.\d+(\.\d+)?$`)
	for _, m := range uses {
		if !pinned.MatchString(strings.TrimSpace(m[1])) {
			t.Errorf("%q is not pinned as owner/name@<40-digit commit> # vX.Y.Z", m[1])
		}
	}
}

// certconv needs no rights beyond the user's own: the image does not run as
// root, and the install steps check the download and stay in the home folder.
func TestInstallAndImageNeedNoRoot(t *testing.T) {
	stages := strings.Split(repoFile(t, "Dockerfile"), "\nFROM ")
	if !regexp.MustCompile(`(?m)^USER [1-9]\d*:[1-9]\d*$`).MatchString(stages[len(stages)-1]) {
		t.Error("the image runs as root: its last stage sets no numeric USER")
	}

	_, install, _ := strings.Cut(repoFile(t, "README.md"), "\n## Install\n")
	install, _, _ = strings.Cut(install, "\n## ")
	if regexp.MustCompile(`(?m)^sudo `).MatchString(install) {
		t.Error("an install step uses sudo")
	}
	check := strings.Index(install, "--check --ignore-missing checksums.txt")
	trust := strings.Index(install, "xattr -d com.apple.quarantine")
	if check < 0 || trust < check {
		t.Error("the quarantine flag comes off before the checksum is checked")
	}
	for line := range strings.Lines(install) {
		if strings.Contains(line, "docker run") && strings.Contains(line, " show ") && !strings.Contains(line, ":ro\"") {
			t.Errorf("reading mounts the folder writable: %s", line)
		}
	}
}
