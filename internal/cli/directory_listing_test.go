package cli

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestDirectoryListing_ShowsCertLikeFiles(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{
		"a.pem", "a.der", "a.pfx", "a.p12", "a.cer", "a.crt", "a.key", "a.pub", "a.p7b", "a.p7c",
		"a.b64", "a.base64", "B.PEM", ".hidden.pem", "notes.txt", "pem", "a.pem.bak",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := discoverDirectoryEntries(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.name)
	}
	want := []string{"B.PEM", "a.b64", "a.base64", "a.cer", "a.crt", "a.der", "a.key", "a.p12", "a.p7b", "a.p7c", "a.pem", "a.pfx", "a.pub"}
	if !slices.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}
