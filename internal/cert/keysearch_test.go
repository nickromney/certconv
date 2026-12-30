package cert

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	unencryptedKey = "-----BEGIN PRIVATE KEY-----\nMAA=\n-----END PRIVATE KEY-----\n"
	encryptedKey   = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMAA=\n-----END ENCRYPTED PRIVATE KEY-----\n"
	fakeCertPEM    = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n"
)

// keySearch is an openssl stand-in for which the key files named in matching
// hold the certificate's key and every other key holds a different one.
type keySearch struct {
	matching []string
	failing  []string // keys openssl cannot read
	certErr  error
	onKey    func()

	certReads [][]string
	tried     []string
}

func (k *keySearch) Run(ctx context.Context, args ...string) ([]byte, []byte, error) {
	return k.RunWithExtraFiles(ctx, nil, args...)
}

func (k *keySearch) RunWithExtraFiles(_ context.Context, files []ExtraFile, args ...string) ([]byte, []byte, error) {
	const pub = "-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n"
	if args[0] == "x509" {
		k.certReads = append(k.certReads, slices.Clone(args))
		if k.certErr != nil {
			return nil, nil, k.certErr
		}
		return []byte(fmt.Sprintf(pub, "CERT")), nil, nil
	}
	block, _ := pem.Decode(files[len(files)-1].Data)
	name := string(block.Bytes[2:])
	k.tried = append(k.tried, name)
	if k.onKey != nil {
		k.onKey()
	}
	switch {
	case slices.Contains(k.failing, name):
		return nil, []byte("unable to load key"), errExit
	case slices.Contains(k.matching, name):
		return []byte(fmt.Sprintf(pub, "CERT")), nil, nil
	}
	return []byte(fmt.Sprintf(pub, "OTHER")), nil, nil
}

// keyNamed is a stand-in for a key that openssl's stand-in knows by name.
func keyNamed(name, content string) []byte {
	der := append([]byte{0x30, byte(len(name))}, name...)
	const empty = "PRIVATE KEY-----\nMAA=\n"
	return []byte(strings.Replace(content, empty, "PRIVATE KEY-----\n"+base64.StdEncoding.EncodeToString(der)+"\n", 1))
}

func keyDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		write(t, dir, name, keyNamed(name, content))
	}
	return dir
}

func TestFindMatchingKey_TriesTheLikeliestFilesFirst(t *testing.T) {
	ctx := context.Background()
	dir := keyDir(t, map[string]string{
		"site.crt":    fakeCertPEM,
		"site.key":    unencryptedKey,
		"site.pem":    unencryptedKey,
		"a.key":       unencryptedKey,
		"B.KEY":       unencryptedKey,
		"z.pem":       unencryptedKey,
		".hidden.key": unencryptedKey, // dotfiles are not searched
		"notes.txt":   unencryptedKey, // nor other extensions
		"locked.key":  encryptedKey,   // tried; openssl decides it cannot be read
		"chain.pem":   fakeCertPEM,    // a certificate, not a key
		"empty.key":   "",
	})
	if err := os.Mkdir(filepath.Join(dir, "dir.key"), 0o755); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "site.crt")

	exec := &keySearch{}
	got, err := NewEngine(exec).FindMatchingKey(ctx, certPath)
	if got != "" || err != nil {
		t.Fatalf("nothing matches: got %q, %v", got, err)
	}
	// The certificate's own name first, then the directory in name order,
	// each file once.
	if want := []string{"site.key", "site.pem", "B.KEY", "a.key", "locked.key", "z.pem"}; !slices.Equal(exec.tried, want) {
		t.Errorf("tried %v, want %v", exec.tried, want)
	}
	if len(exec.certReads) != 1 || !slices.Equal(exec.certReads[0], []string{"x509", "-pubkey", "-noout"}) {
		t.Errorf("certificate reads: %v", exec.certReads)
	}

	t.Run("stops at the first match", func(t *testing.T) {
		exec := &keySearch{matching: []string{"a.key", "z.pem"}}
		got, err := NewEngine(exec).FindMatchingKey(ctx, certPath)
		if got != filepath.Join(dir, "a.key") || err != nil {
			t.Errorf("got %q, %v", got, err)
		}
		if want := []string{"site.key", "site.pem", "B.KEY", "a.key"}; !slices.Equal(exec.tried, want) {
			t.Errorf("tried %v, want %v", exec.tried, want)
		}
	})

	t.Run("a file holding a certificate and its key can match", func(t *testing.T) {
		write(t, dir, "bundle.pem", keyNamed("bundle.pem", fakeCertPEM+unencryptedKey))
		t.Cleanup(func() { _ = os.Remove(filepath.Join(dir, "bundle.pem")) })
		exec := &keySearch{matching: []string{"bundle.pem"}}
		if got, err := NewEngine(exec).FindMatchingKey(ctx, certPath); got != filepath.Join(dir, "bundle.pem") || err != nil {
			t.Errorf("got %q, %v", got, err)
		}
	})

	t.Run("a key openssl cannot read is passed over", func(t *testing.T) {
		exec := &keySearch{failing: []string{"site.key", "site.pem"}, matching: []string{"B.KEY"}}
		if got, err := NewEngine(exec).FindMatchingKey(ctx, certPath); got != filepath.Join(dir, "B.KEY") || err != nil {
			t.Errorf("got %q, %v", got, err)
		}
	})

	t.Run("a .pem certificate is not tried as its own key", func(t *testing.T) {
		pemCert := filepath.Join(dir, "chain.pem")
		write(t, dir, "chain.key", keyNamed("chain.key", unencryptedKey))
		exec := &keySearch{matching: []string{"chain.key", "chain.pem"}}
		if got, err := NewEngine(exec).FindMatchingKey(ctx, pemCert); got != filepath.Join(dir, "chain.key") || err != nil {
			t.Errorf("got %q, %v", got, err)
		}
		if !slices.Equal(exec.tried, []string{"chain.key"}) {
			t.Errorf("tried %v", exec.tried)
		}
	})

	t.Run("a DER certificate is read as DER", func(t *testing.T) {
		der := write(t, dir, "site.der", []byte{0x30, 0x03, 0x02, 0x01, 0x00})
		exec := &keySearch{matching: []string{"site.key"}}
		if got, err := NewEngine(exec).FindMatchingKey(ctx, der); got != filepath.Join(dir, "site.key") || err != nil {
			t.Errorf("got %q, %v", got, err)
		}
		if !slices.Equal(exec.certReads[0], []string{"x509", "-in", der, "-inform", "DER", "-pubkey", "-noout"}) {
			t.Errorf("certificate read as %v", exec.certReads[0])
		}
	})
}

func TestFindMatchingKey_GivesUpAfterTenKeys(t *testing.T) {
	files := map[string]string{"site.crt": fakeCertPEM, "site.key": unencryptedKey}
	for i := range 30 {
		files[fmt.Sprintf("k-%02d.key", i)] = unencryptedKey
		files[fmt.Sprintf("c-%02d.pem", i)] = fakeCertPEM // not keys: these do not use up the allowance
	}
	dir := keyDir(t, files)

	// The eleventh key would have matched.
	exec := &keySearch{matching: []string{"k-09.key"}}
	got, err := NewEngine(exec).FindMatchingKey(context.Background(), filepath.Join(dir, "site.crt"))
	if got != "" || err != nil {
		t.Errorf("got %q, %v", got, err)
	}
	if len(exec.tried) != 10 || exec.tried[0] != "site.key" || exec.tried[9] != "k-08.key" || len(exec.certReads) != 1 {
		t.Errorf("tried %v after %d certificate reads", exec.tried, len(exec.certReads))
	}

	exec = &keySearch{matching: []string{"k-08.key"}}
	if got, _ := NewEngine(exec).FindMatchingKey(context.Background(), filepath.Join(dir, "site.crt")); got != filepath.Join(dir, "k-08.key") {
		t.Errorf("the tenth key: got %q", got)
	}
}

func TestFindMatchingKey_WhenThereIsNothingToFind(t *testing.T) {
	ctx := context.Background()

	t.Run("no keys means no openssl", func(t *testing.T) {
		dir := keyDir(t, map[string]string{"site.crt": fakeCertPEM, "other.pem": fakeCertPEM})
		exec := &keySearch{}
		got, err := NewEngine(exec).FindMatchingKey(ctx, filepath.Join(dir, "site.crt"))
		if got != "" || err != nil || len(exec.certReads) != 0 {
			t.Errorf("got %q, %v after %d certificate reads", got, err, len(exec.certReads))
		}
	})

	t.Run("an unreadable certificate matches nothing", func(t *testing.T) {
		dir := keyDir(t, map[string]string{"site.crt": fakeCertPEM, "site.key": unencryptedKey, "b.key": unencryptedKey})
		exec := &keySearch{certErr: errExit, matching: []string{"site.key"}}
		got, err := NewEngine(exec).FindMatchingKey(ctx, filepath.Join(dir, "site.crt"))
		if got != "" || err != nil || len(exec.tried) != 0 || len(exec.certReads) != 1 {
			t.Errorf("got %q, %v; keys tried: %v; certificate reads: %d", got, err, exec.tried, len(exec.certReads))
		}
	})

	t.Run("a missing directory is an error", func(t *testing.T) {
		exec := &keySearch{}
		got, err := NewEngine(exec).FindMatchingKey(ctx, filepath.Join(t.TempDir(), "gone", "site.crt"))
		if got != "" || !errors.Is(err, os.ErrNotExist) {
			t.Errorf("got %q, %v", got, err)
		}
	})
}

func TestFindMatchingKey_StopsWhenCancelled(t *testing.T) {
	dir := keyDir(t, map[string]string{"site.crt": fakeCertPEM, "a.key": unencryptedKey, "b.key": unencryptedKey, "c.key": unencryptedKey})
	certPath := filepath.Join(dir, "site.crt")

	t.Run("before it starts", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		exec := &keySearch{matching: []string{"a.key"}}
		// Not even the directory is read: a missing one is not reported.
		got, err := NewEngine(exec).FindMatchingKey(ctx, filepath.Join(dir, "gone", "site.crt"))
		if got != "" || !errors.Is(err, context.Canceled) || len(exec.certReads) != 0 {
			t.Errorf("got %q, %v", got, err)
		}
	})

	t.Run("between keys", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		exec := &keySearch{matching: []string{"b.key"}, onKey: cancel}
		got, err := NewEngine(exec).FindMatchingKey(ctx, certPath)
		if got != "" || !errors.Is(err, context.Canceled) {
			t.Errorf("got %q, %v", got, err)
		}
		if strings.Join(exec.tried, ",") != "a.key" {
			t.Errorf("tried %v after cancellation", exec.tried)
		}
	})
}
