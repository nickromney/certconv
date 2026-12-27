package arch

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/nickromney/certconv/test/testutil"
)

// The documents name files as evidence. A path that has moved, or that only
// exists on one person's machine, is evidence of nothing.
func TestDocumentsNameFilesThatExist(t *testing.T) {
	root := testutil.RepoRoot(t)
	docs, err := filepath.Glob(filepath.Join(root, "docs", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"README.md", "TESTING.md", "SECURITY.md"} {
		docs = append(docs, filepath.Join(root, name))
	}

	named := regexp.MustCompile("`((?:internal|test|scripts|cmd|docs|\\.github)/[^`\\s:]*)(?::\\d+)?`")
	checked := 0
	for _, doc := range docs {
		if filepath.Base(doc) == "REVIEW-FOLLOWUP.md" {
			continue // a dated record; it says its paths are from then
		}
		text, err := os.ReadFile(doc)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(text), "/Users/") {
			t.Errorf("%s names a path in someone's home directory", filepath.Base(doc))
		}
		for _, match := range named.FindAllStringSubmatch(string(text), -1) {
			checked++
			if found, err := filepath.Glob(filepath.Join(root, match[1])); err != nil || len(found) == 0 {
				t.Errorf("%s names %s, which does not exist", filepath.Base(doc), match[1])
			}
		}
	}
	if checked == 0 {
		t.Fatal("found no paths in the documents")
	}
}
