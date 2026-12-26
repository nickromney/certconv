package tui

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The file pane and the picker list the same directory. The picker also shows
// hidden files, and files one level down.
func TestFileLists_ShowCertLikeFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"a.pem", "a.der", "a.pfx", "a.p12", "a.cer", "a.crt", "a.key", "a.pub", "a.p7b", "a.p7c",
		"a.b64", "a.base64", "B.PEM", ".hidden.pem", "notes.txt", "pem", "a.pem.bak",
		"sub/c.pem", "sub/c.b64", "sub/c.txt",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var pane []string
	fp := newFilePane(dir)
	for _, e := range fp.entries {
		if !e.isDir {
			pane = append(pane, e.name)
		}
	}
	want := []string{"B.PEM", "a.b64", "a.base64", "a.cer", "a.crt", "a.der", "a.key", "a.p12", "a.p7b", "a.p7c", "a.pem", "a.pfx", "a.pub"}
	if !slices.Equal(pane, want) {
		t.Errorf("file pane: got  %v\nwant %v", pane, want)
	}

	entries, err := listPickerEntries(dir)
	if err != nil {
		t.Fatal(err)
	}
	var picker []string
	for _, e := range entries {
		if !e.isDir {
			picker = append(picker, e.name)
		}
	}
	want = []string{".hidden.pem", "B.PEM", "a.b64", "a.base64", "a.cer", "a.crt", "a.der", "a.key", "a.p12", "a.p7b", "a.p7c", "a.pem", "a.pfx", "a.pub", "sub/c.b64", "sub/c.pem"}
	if !slices.Equal(picker, want) {
		t.Errorf("picker: got  %v\nwant %v", picker, want)
	}
}
