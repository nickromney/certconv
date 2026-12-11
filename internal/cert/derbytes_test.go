package cert

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestDERBytes_ForEveryKindOfFile(t *testing.T) {
	ctx := context.Background()
	p := newPKI(t)
	eng := NewDefaultEngine()
	real := &OSExecutor{}

	// What openssl itself makes of the key, with and without a passphrase.
	keyDER, stderr, err := real.RunWithExtraFiles(ctx, []ExtraFile{{}}, "pkey", "-in", p.keyPath, "-passin", "fd:3", "-outform", "DER")
	if err != nil {
		t.Fatalf("openssl: %v %s", err, stderr)
	}
	lockedKey := write(t, p.dir, "locked.key", nil)
	if _, stderr, err := real.RunWithExtraFiles(ctx, []ExtraFile{{Data: []byte("key pass")}},
		"pkey", "-in", p.keyPath, "-aes256", "-passout", "fd:3", "-out", lockedKey); err != nil {
		t.Fatalf("openssl: %v %s", err, stderr)
	}

	pfx := p.dir + "/bundle.pfx"
	if err := eng.ToPFX(ctx, p.leafPath, p.keyPath, pfx, "pfx pass", p.rootPath, ""); err != nil {
		t.Fatal(err)
	}
	leafDER := p.leaf.cert.Raw
	before := listDir(t, p.dir)

	for _, tc := range []struct {
		label, path           string
		password, keyPassword string
		want                  []byte
	}{
		{"PEM certificate", p.leafPath, "", "", leafDER},
		{"key and certificate in one file", write(t, t.TempDir(), "both.pem", slices.Concat(p.leaf.keyPEM(t), p.leaf.certPEM())), "", "", leafDER},
		{"DER is returned as it is", write(t, t.TempDir(), "leaf.der", leafDER), "", "", leafDER},
		{"DER under another name", write(t, t.TempDir(), "leaf.bin", leafDER), "", "", leafDER},
		{"PFX gives its own certificate, not its CA's", pfx, "pfx pass", "", leafDER},
		{"Base64", write(t, t.TempDir(), "leaf.b64", []byte(encodeBase64(leafDER)+"\n")), "", "", leafDER},
		{"private key", p.keyPath, "", "", keyDER},
		{"encrypted private key", lockedKey, "", "key pass", keyDER},
	} {
		t.Run(tc.label, func(t *testing.T) {
			tmp := t.TempDir()
			t.Setenv("TMPDIR", tmp)
			got, err := eng.DERBytes(ctx, tc.path, tc.password, tc.keyPassword)
			if err != nil || !bytes.Equal(got, tc.want) {
				t.Errorf("got %d bytes, %v; want %d bytes", len(got), err, len(tc.want))
			}
			// A private key may have passed through the temp directory.
			if left := listDir(t, tmp); len(left) != 0 {
				t.Errorf("left in the temp directory: %v", left)
			}
		})
	}
	if after := listDir(t, p.dir); !slices.Equal(after, before) {
		t.Errorf("files beside the inputs changed: %v, was %v", after, before)
	}

	t.Run("what cannot be converted", func(t *testing.T) {
		dir := t.TempDir()
		for label, tc := range map[string]struct {
			path, password, keyPassword string
			check                       func(error) bool
		}{
			"missing file":       {dir + "/gone.pem", "", "", func(err error) bool { return strings.HasPrefix(err.Error(), "detect type: ") }},
			"empty DER":          {write(t, dir, "empty.der", nil), "", "", func(err error) bool { return err.Error() == "conversion to DER produced empty output" }},
			"wrong PFX password": {pfx, "wrong", "", IsPFXIncorrectPassword},
			"wrong key password": {lockedKey, "", "wrong", func(err error) bool { return strings.HasPrefix(err.Error(), "convert key to DER: ") }},
			"Base64 of nothing":  {write(t, dir, "empty.b64", []byte("\n")), "", "", func(err error) bool { return err.Error() == "conversion to DER produced empty output" }},
			"not Base64":         {write(t, dir, "bad.b64", []byte("!!!")), "", "", func(err error) bool { return strings.Contains(err.Error(), "base64 decoding failed") }},
			"plain text": {write(t, dir, "notes.txt", []byte("hello")), "", "", func(err error) bool {
				return errors.Is(err, ErrNoDERForm) &&
					err.Error() == `quick DER conversion not supported for detected type "unknown" (use explicit subcommands)`
			}},
			"public key": {write(t, dir, "id.pub", []byte("ssh-ed25519 "+sshPayloadPadded)), "", "", func(err error) bool { return errors.Is(err, ErrNoDERForm) }},
		} {
			tmp := t.TempDir()
			t.Setenv("TMPDIR", tmp)
			got, err := eng.DERBytes(ctx, tc.path, tc.password, tc.keyPassword)
			if err == nil || got != nil || !tc.check(err) {
				t.Errorf("%s: got %d bytes, %v", label, len(got), err)
			}
			if left := listDir(t, tmp); len(left) != 0 {
				t.Errorf("%s: left in the temp directory: %v", label, left)
			}
		}
	})
}
