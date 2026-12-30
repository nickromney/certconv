package cert

import (
	"bytes"
	"context"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nickromney/certconv/test/testutil"
)

// damaged returns a PEM block with a character in it that Base64 does not have.
func damaged(block []byte) []byte {
	lines := bytes.SplitN(bytes.Clone(block), []byte("\n"), 3)
	lines[1][5] = '!'
	return bytes.Join(lines, []byte("\n"))
}

// Every operation on "the certificate in this file" means the first one. When
// that one is damaged the answer must not be about the second.
func TestDamagedFirstCertificateIsNotPassedOver(t *testing.T) {
	ctx := context.Background()
	eng := NewDefaultEngine()
	p := newPKI(t)
	other := issue(t, "other.example", p.root, issueOptions{})
	otherKey := write(t, p.dir, "other.key", other.keyPEM(t))
	path := write(t, p.dir, "bundle.pem", append(damaged(p.leaf.certPEM()), other.certPEM()...))
	dest := filepath.Join(t.TempDir(), "out")

	for name, op := range map[string]func() error{
		"summary":  func() error { _, err := eng.Summary(ctx, path, ""); return err },
		"details":  func() error { _, err := eng.Details(ctx, path, ""); return err },
		"expiry":   func() error { _, err := eng.Expiry(ctx, path, 0); return err },
		"match":    func() error { _, err := eng.MatchKeyToCert(ctx, path, otherKey, ""); return err },
		"verify":   func() error { _, err := eng.VerifyChain(ctx, path, p.rootPath); return err },
		"lint":     func() error { _, err := LintFile(path); return err },
		"DER":      func() error { return eng.ToDER(ctx, path, dest, false, "") },
		"DERBytes": func() error { _, err := eng.DERBytes(ctx, path, "", ""); return err },
		"PFX":      func() error { return eng.ToPFX(ctx, path, otherKey, dest, "pw", "", "") },
		"combine":  func() error { return eng.CombinePEM(ctx, path, otherKey, dest, "", "") },
		"chain":    func() error { _, _, err := OrderChain(path); return err },
	} {
		if err := op(); err == nil {
			t.Errorf("%s: answered about the second certificate", name)
		}
	}
	if left := listDir(t, filepath.Dir(dest)); len(left) != 0 {
		t.Errorf("wrote %v", left)
	}
}

func TestDamagedFirstBlockGivesNoModulus(t *testing.T) {
	ctx := context.Background()
	eng := NewDefaultEngine()
	a, b := testutil.MakeCertPair(t), testutil.MakeCertPair(t)
	for _, files := range [][2]string{{a.CertPath, b.CertPath}, {a.KeyPath, b.KeyPath}} {
		first, _ := os.ReadFile(files[0])
		second, _ := os.ReadFile(files[1])
		path := write(t, t.TempDir(), filepath.Base(files[0]), append(damaged(first), second...))
		if m, err := eng.RSAModulus(ctx, path); err == nil {
			t.Errorf("%s: got %.12s, which is the second one's", filepath.Base(path), m)
		}
	}
}

func TestDamagedFirstKeyIsNotPassedOver(t *testing.T) {
	ctx := context.Background()
	eng := NewDefaultEngine()
	p := newPKI(t)
	path := write(t, p.dir, "two.key", append(damaged(p.root.keyPEM(t)), p.leaf.keyPEM(t)...))
	dest := filepath.Join(t.TempDir(), "out")

	if m, err := eng.MatchKeyToCert(ctx, p.leafPath, path, ""); err == nil {
		t.Errorf("match: got %+v", m)
	}
	if err := eng.ToDER(ctx, path, dest, true, ""); err == nil {
		t.Error("to DER: converted the second key")
	}
	if left := listDir(t, filepath.Dir(dest)); len(left) != 0 {
		t.Errorf("wrote %v", left)
	}
}

// A conversion that copies every certificate must not leave out a damaged one.
func TestDamagedLaterCertificateIsReported(t *testing.T) {
	ctx := context.Background()
	eng := NewDefaultEngine()
	p := newPKI(t)
	path := write(t, p.dir, "bundle.pem", append(p.leaf.certPEM(), damaged(p.root.certPEM())...))
	ca := write(t, p.dir, "ca.pem", append(p.root.certPEM(), damaged(p.root.certPEM())...))
	dest := filepath.Join(t.TempDir(), "out")

	for name, op := range map[string]func() error{
		"chain":       func() error { _, _, err := OrderChain(path); return err },
		"PFX":         func() error { return eng.ToPFX(ctx, path, p.keyPath, dest, "pw", "", "") },
		"PFX, CA":     func() error { return eng.ToPFX(ctx, p.leafPath, p.keyPath, dest, "pw", ca, "") },
		"combine":     func() error { return eng.CombinePEM(ctx, path, p.keyPath, dest, "", "") },
		"combine, CA": func() error { return eng.CombinePEM(ctx, p.leafPath, p.keyPath, dest, ca, "") },
	} {
		if err := op(); err == nil || !strings.Contains(err.Error(), "damaged") || name != "chain" && !strings.Contains(err.Error(), "certificate 2 (line ") {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if left := listDir(t, filepath.Dir(dest)); len(left) != 0 {
		t.Errorf("wrote %v", left)
	}
}

// Go's PEM reader and LibreSSL pass over a certificate that follows a byte
// order mark, OpenSSL 3 does not.
func TestByteOrderMarkDoesNotHideTheFirstCertificate(t *testing.T) {
	ctx := context.Background()
	eng := NewDefaultEngine()
	p := newPKI(t)
	path := write(t, p.dir, "bom.pem", slices.Concat(utf8BOM, p.leaf.certPEM(), p.root.certPEM()))

	if der, err := eng.DERBytes(ctx, path, "", ""); err != nil || !bytes.Equal(der, p.leaf.cert.Raw) {
		t.Errorf("DER is not the first certificate's: %v", err)
	}
	if m, err := eng.MatchKeyToCert(ctx, path, p.keyPath, ""); err != nil || !m.Match {
		t.Errorf("match: got %+v, %v", m, err)
	}
	if v, err := eng.VerifyChain(ctx, path, p.rootPath); err != nil || !v.Valid {
		t.Errorf("verify: got %+v, %v", v, err)
	}
	if chain, _, err := OrderChain(path); err != nil || len(chain.Certs) != 2 {
		t.Errorf("chain: got %+v, %v", chain, err)
	}

	exact := &pemOnlyVerify{}
	if _, err := NewEngine(exact).VerifyChain(ctx, path, p.rootPath); err != nil || len(exact.seen) != 2 || exact.seen[0] != string(p.leaf.certPEM()) {
		t.Errorf("verify gave openssl %v, %v", exact.seen, err)
	}

	// What openssl is given has no mark, whichever openssl it is.
	exec := &scriptedExecutor{}
	exec.answer = func([]string) (string, string, error) {
		if data := exec.files[0][0].Data; !bytes.Equal(data, p.leaf.certPEM()) {
			t.Errorf("openssl was given %q", data)
		}
		return "notBefore=Jan  1 00:00:00 2020 GMT\nnotAfter=Jan  1 00:00:00 2099 GMT\n", "", nil
	}
	if _, err := NewEngine(exec).Expiry(ctx, path, 0); err != nil || len(exec.calls) != 1 {
		t.Errorf("expiry: %v after %d runs", err, len(exec.calls))
	}
}

func TestCountCertsAndKeys(t *testing.T) {
	p := newPKI(t)
	path := write(t, p.dir, "all.pem", slices.Concat(p.leaf.certPEM(), p.leaf.keyPEM(t), p.root.certPEM(), damaged(p.root.keyPEM(t))))
	if certs, keys := CountCerts(path), CountKeys(path); certs != 2 || keys != 2 {
		t.Errorf("got %d certificates and %d keys, want 2 and 2", certs, keys)
	}
	if n := CountCerts(filepath.Join(p.dir, "missing")); n != 0 {
		t.Errorf("a missing file holds %d certificates", n)
	}
}

// A CA made again under the same name has a new key, and did not sign what the
// old one signed.
func TestChain_WarnsWhenTheIssuerDidNotSign(t *testing.T) {
	root := issue(t, "root", nil, issueOptions{ca: true})
	again := issue(t, "root", nil, issueOptions{ca: true})
	leaf := issue(t, "leaf", root, issueOptions{})
	dir := t.TempDir()

	good, _, err := OrderChain(write(t, dir, "good.pem", bundle(leaf, root)))
	if err != nil || len(good.Warnings) != 0 {
		t.Errorf("signed chain: got %+v, %v", good, err)
	}
	bad, _, err := OrderChain(write(t, dir, "bad.pem", bundle(leaf, again)))
	if err != nil || len(bad.Warnings) != 1 || !strings.Contains(bad.Warnings[0], "not signed") {
		t.Errorf("unsigned chain: got %+v, %v", bad, err)
	}
}

// openssl adds the CAs that are installed on the computer to the CA file it is
// given. Here the root is installed, in each place openssl can be told of.
func TestVerifyChain_TrustsOnlyTheCAFile(t *testing.T) {
	ctx := context.Background()
	p := newPKI(t)
	inter := issue(t, "inter", p.root, issueOptions{ca: true})
	leaf := issue(t, "leaf", inter, issueOptions{})
	leafPath, interPath := write(t, p.dir, "l.pem", leaf.certPEM()), write(t, p.dir, "i.pem", inter.certPEM())
	fullPath := write(t, p.dir, "full.pem", bundle(inter, p.root))

	installed := t.TempDir()
	hash, _, err := (&OSExecutor{}).Run(ctx, "x509", "-in", p.rootPath, "-noout", "-hash")
	if err != nil {
		t.Fatal(err)
	}
	write(t, installed, strings.TrimSpace(string(hash))+".0", p.root.certPEM())
	write(t, installed, "cert.pem", p.root.certPEM())
	conf := write(t, installed, "openssl.cnf", []byte("openssl_conf = a\n[a]\nssl_conf = b\n[b]\nsystem_default = c\n[c]\nVerifyCAPath = "+installed+"\nVerifyCAFile = "+p.rootPath+"\n"))

	for _, env := range []map[string]string{
		{},
		{"SSL_CERT_DIR": installed},
		{"SSL_CERT_FILE": p.rootPath},
		{"OPENSSL_CONF": conf},
		{"SSL_CERT_DIR": installed, "SSL_CERT_FILE": p.rootPath, "OPENSSL_CONF": conf},
	} {
		t.Run(strings.Join(slices.Sorted(maps.Keys(env)), "+"), func(t *testing.T) {
			for name, value := range env {
				t.Setenv(name, value)
			}
			eng := NewDefaultEngine()
			if v, err := eng.VerifyChain(ctx, leafPath, interPath); err != nil || v.Valid {
				t.Errorf("without the root: got %+v, %v", v, err)
			}
			if out, _, _ := (&OSExecutor{}).Run(ctx, "verify", "-CAfile", p.rootPath, p.rootPath); len(out) == 0 {
				return // LibreSSL runs nothing at all with this configuration
			}
			if v, err := eng.VerifyChain(ctx, leafPath, fullPath); err != nil || !v.Valid {
				t.Errorf("with the root: got %+v, %v", v, err)
			}
			if os.Getenv("SSL_CERT_DIR") != env["SSL_CERT_DIR"] {
				t.Error("the environment of certconv itself was changed")
			}
		})
	}
}

// Of all the private keys in the files, only the one that was compared with the
// certificate is copied.
func TestCombine_CopiesNoOtherKey(t *testing.T) {
	ctx := context.Background()
	eng := NewDefaultEngine()
	p := newPKI(t)
	inter := issue(t, "inter", p.root, issueOptions{ca: true})
	leaf, root, key, other := p.leaf.certPEM(), p.root.certPEM(), p.leaf.keyPEM(t), p.root.keyPEM(t)
	ssh := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nMAA=\n-----END OPENSSH PRIVATE KEY-----\n")
	params := pem.EncodeToMemory(&pem.Block{Type: "DH PARAMETERS", Bytes: []byte{0x30, 0}})
	indented := bytes.ReplaceAll(append([]byte("\n"), other...), []byte("\n"), []byte("\n  "))
	dashless := bytes.Replace(other, []byte("-----BEGIN"), []byte("----BEGIN"), 1)
	noted := []byte("the key for example.com, do not share\n")

	for label, tc := range map[string]struct {
		cert, key, ca []byte
		want          []byte
	}{
		"certificate alone":             {leaf, key, root, slices.Concat(leaf, key, root)},
		"no CA":                         {leaf, key, nil, slices.Concat(leaf, key)},
		"its own key is there already":  {slices.Concat(leaf, key), key, nil, slices.Concat(leaf, key)},
		"key first":                     {slices.Concat(key, leaf), key, nil, slices.Concat(leaf, key)},
		"another key is there already":  {slices.Concat(leaf, other), key, nil, slices.Concat(leaf, key)},
		"the right key, then another":   {slices.Concat(leaf, key, other), key, nil, slices.Concat(leaf, key)},
		"two keys in the key file":      {leaf, slices.Concat(key, other), nil, slices.Concat(leaf, key)},
		"an OpenSSH key before the key": {leaf, slices.Concat(ssh, key), nil, slices.Concat(leaf, key)},
		"the CA's key":                  {leaf, key, slices.Concat(root, other), slices.Concat(leaf, key, root)},
		"the CA's OpenSSH key":          {leaf, key, slices.Concat(ssh, root), slices.Concat(leaf, key, root)},
		"an indented key":               {slices.Concat(leaf, indented), key, slices.Concat(root, indented), slices.Concat(leaf, key, root)},
		"a key with a dash missing":     {slices.Concat(leaf, dashless), key, slices.Concat(dashless, root), slices.Concat(leaf, key, root)},
		"text around the blocks":        {slices.Concat(noted, leaf, noted), slices.Concat(noted, key), root, slices.Concat(leaf, key, root)},
		"a chain and parameters":        {slices.Concat(leaf, inter.certPEM(), params), slices.Concat(params, key), root, slices.Concat(leaf, inter.certPEM(), key, root)},
	} {
		dir := t.TempDir()
		ca := ""
		if tc.ca != nil {
			ca = write(t, dir, "ca.pem", tc.ca)
		}
		dest := filepath.Join(dir, "out.pem")
		err := eng.CombinePEM(ctx, write(t, dir, "c.pem", tc.cert), write(t, dir, "k.pem", tc.key), dest, ca, "")
		got, _ := os.ReadFile(dest)
		if err != nil || !bytes.Equal(got, tc.want) {
			t.Errorf("%s: %v, got\n%s", label, err, got)
		}
	}

	dest := filepath.Join(t.TempDir(), "out.pem")
	caDER := write(t, p.dir, "ca.der", p.root.cert.Raw)
	if err := eng.CombinePEM(ctx, p.leafPath, p.keyPath, dest, caDER, ""); err == nil {
		t.Error("a CA file in DER: no error")
	}
	if _, err := os.Stat(dest); err == nil {
		t.Error("a CA file in DER: wrote a file")
	}
}

// openssl would protect the PFX with the first line, or the first 1023 bytes.
func TestToPFX_RefusesAPasswordThatWouldBeCutShort(t *testing.T) {
	ctx := context.Background()
	eng := NewDefaultEngine()
	p := newPKI(t)
	longest := strings.Repeat("x", 1023)
	for password, ok := range map[string]bool{
		"one\ntwo": false, "nul\x00byte": false, longest + "x": false,
		longest: true, "": true, "pässwörd €": true,
	} {
		dest := filepath.Join(t.TempDir(), "out.pfx")
		if err := eng.ToPFX(ctx, p.leafPath, p.keyPath, dest, password, "", ""); (err == nil) != ok {
			t.Errorf("%.12q (%d bytes): got %v", password, len(password), err)
		}
		if !ok {
			continue
		}
		if s, err := eng.Summary(ctx, dest, password); err != nil || !strings.Contains(s.Subject, "leaf.example") {
			t.Errorf("%.12q (%d bytes) does not open it: %+v, %v", password, len(password), s, err)
		}
	}
}

func TestFromBase64_RefusesAnEmptyResult(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "out")
	err := NewDefaultEngine().FromBase64(context.Background(), write(t, dir, "empty.b64", []byte(" \n")), dest)
	if !errors.Is(err, ErrEmptyOutput) {
		t.Errorf("got %v, want ErrEmptyOutput", err)
	}
	if _, err := os.Stat(dest); err == nil {
		t.Error("wrote an empty file")
	}
}

// An openssl that writes a private key into a file leaves it there if certconv
// is stopped before it can clean up.
func TestOpenSSLNeverWritesAKeyToAFile(t *testing.T) {
	ctx := context.Background()
	p := newPKI(t)
	exec := &recordingExecutor{}
	eng := NewEngine(exec)
	out := t.TempDir()
	pfx, der := filepath.Join(out, "a.pfx"), filepath.Join(out, "a.der")
	for _, op := range []func() error{
		func() error { return eng.ToPFX(ctx, p.leafPath, p.keyPath, pfx, "pw", "", "") },
		func() error { _, err := eng.FromPFX(ctx, pfx, filepath.Join(out, "x"), "pw"); return err },
		func() error { return eng.ToDER(ctx, p.keyPath, der, true, "") },
		func() error { return eng.FromDER(ctx, der, filepath.Join(out, "a.key"), true, "") },
		func() error { _, err := eng.DERBytes(ctx, p.keyPath, "", ""); return err },
		func() error { _, err := eng.PFXBytes(ctx, p.leafPath, p.keyPath, "pw", ""); return err },
	} {
		if err := op(); err != nil {
			t.Fatal(err)
		}
	}
	if len(exec.calls) < 8 {
		t.Fatalf("saw only %d openssl runs", len(exec.calls))
	}
	for _, call := range exec.calls {
		if slices.Contains(call.args, "-out") {
			t.Errorf("openssl writes the output of %v itself", call.args)
		}
	}
}

func TestCreateExclusive_RemovesAPartialFile(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "out.key")
	full := errors.New("no space left on device")
	err := createExclusive(dest, 0o600, func(w io.Writer) error {
		_, _ = w.Write([]byte("half a key"))
		return full
	})
	if !errors.Is(err, full) || len(listDir(t, dir)) != 0 {
		t.Errorf("got %v, left %v", err, listDir(t, dir))
	}

	// Someone else's file that has taken its place stays.
	err = createExclusive(dest, 0o600, func(io.Writer) error {
		if err := os.Remove(dest); err != nil {
			t.Fatal(err)
		}
		write(t, dir, "out.key", []byte("theirs"))
		return full
	})
	if data, _ := os.ReadFile(dest); !errors.Is(err, full) || string(data) != "theirs" {
		t.Errorf("got %v, file holds %q", err, data)
	}
}

// exFAT and FAT have no hard links.
func TestOutputs_OnAFilesystemWithoutHardLinks(t *testing.T) {
	old := linkFile
	t.Cleanup(func() { linkFile = old })
	linkFile = func(_, _ string) error { return errors.New("operation not supported") }

	ctx := context.Background()
	eng := NewDefaultEngine()
	p := newPKI(t)
	out := t.TempDir()
	pfx := filepath.Join(out, "a.pfx")
	if err := eng.ToPFX(ctx, p.leafPath, p.keyPath, pfx, "pw", p.rootPath, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.FromPFX(ctx, pfx, out, "pw"); err != nil {
		t.Fatal(err)
	}
	if got := listDir(t, out); !slices.Equal(got, []string{"a-ca.crt", "a.crt", "a.key", "a.pfx"}) {
		t.Errorf("directory holds %v", got)
	}
	for name, perm := range map[string]os.FileMode{"a.pfx": 0o600, "a.key": 0o600} {
		if info, err := os.Stat(filepath.Join(out, name)); err != nil || info.Mode().Perm() != perm {
			t.Errorf("%s: %v, %v", name, info.Mode(), err)
		}
	}
	before := snapshot(t, out)
	if err := commitStagedOutputs([]stagedOutput{
		{write(t, p.dir, "t1", []byte("1")), filepath.Join(out, "new"), 0o600},
		{write(t, p.dir, "t2", []byte("2")), pfx, 0o600},
	}); !IsOutputExists(err) {
		t.Errorf("got %v, want an OutputExistsError", err)
	}
	if !mapsEqual(before, snapshot(t, out)) {
		t.Errorf("a refused set left %v", listDir(t, out))
	}
}

func TestFromP7B_WritesAllOrNothing(t *testing.T) {
	ctx := context.Background()
	p := newPKI(t)
	p7b := makeP7B(t, p.dir, p.leafPath, p.rootPath)
	old := linkFile
	t.Cleanup(func() { linkFile = old })
	links := 0
	linkFile = func(tmp, dest string) error {
		if links++; links == 2 {
			return os.ErrExist
		}
		return old(tmp, dest)
	}
	out := t.TempDir()
	if _, err := NewDefaultEngine().FromP7B(ctx, p7b, out); err == nil {
		t.Error("no error for the second certificate")
	}
	if left := listDir(t, out); len(left) != 0 {
		t.Errorf("left %v", left)
	}
}

func TestFromPFX_ReportsCACertificatesItCannotExtract(t *testing.T) {
	ctx := context.Background()
	p := newPKI(t)
	pfx := filepath.Join(p.dir, "a.pfx")
	if err := NewDefaultEngine().ToPFX(ctx, p.leafPath, p.keyPath, pfx, "pw", p.rootPath, ""); err != nil {
		t.Fatal(err)
	}
	injected := errors.New("injected")
	eng := NewEngine(pfxFailureExecutor{Executor: &OSExecutor{}, beforeCA: func() error { return injected }})
	out := t.TempDir()
	if _, err := eng.FromPFX(ctx, pfx, out, "pw"); !errors.Is(err, injected) || len(listDir(t, out)) != 0 {
		t.Errorf("got %v, left %v", err, listDir(t, out))
	}
}

func TestFromPFX_WithoutAPrivateKeySaysSo(t *testing.T) {
	ctx := context.Background()
	p := newPKI(t)
	pfx := filepath.Join(p.dir, "certs.pfx")
	if _, stderr, err := (&OSExecutor{}).Run(ctx, "pkcs12", "-export", "-nokeys", "-in", p.leafPath, "-passout", "pass:pw", "-out", pfx); err != nil {
		t.Fatalf("openssl: %v %s", err, stderr)
	}
	out := filepath.Join(t.TempDir(), "new")
	_, err := NewDefaultEngine().FromPFX(ctx, pfx, out, "pw")
	if !errors.Is(err, ErrEmptyOutput) || !strings.Contains(err.Error(), "private key") {
		t.Errorf("got %v", err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("created the output directory")
	}
}

// caFirstPFX is a PFX that stores the CA certificate ahead of the leaf, as
// Windows does. openssl never writes one, so its safe bags are swapped here.
func caFirstPFX(t *testing.T, p *pki) string {
	t.Helper()
	plain := filepath.Join(p.dir, "plain.pfx")
	_, stderr, err := (&OSExecutor{}).Run(context.Background(), "pkcs12", "-export",
		"-in", p.leafPath, "-inkey", p.keyPath, "-certfile", p.rootPath,
		"-keypbe", "NONE", "-certpbe", "NONE", "-nomac", "-passout", "pass:", "-out", plain)
	if err != nil {
		t.Fatalf("openssl: %v %s", err, stderr)
	}
	data, err := os.ReadFile(plain)
	if err != nil {
		t.Fatal(err)
	}
	// The two bags are neighbours, so swapping them changes no length.
	bag := func(der []byte) (start, end int) {
		at := bytes.Index(data, der)
		for start = at - 1; start >= 0; start-- {
			var raw asn1.RawValue
			rest, err := asn1.Unmarshal(data[start:], &raw)
			// SEQUENCE { OID certBag, ...
			if err == nil && raw.Tag == asn1.TagSequence && bytes.HasPrefix(raw.Bytes, []byte{0x06, 0x0b, 0x2a, 0x86, 0x48}) {
				return start, len(data) - len(rest)
			}
		}
		t.Fatal("no certificate bag found")
		return 0, 0
	}
	leafStart, leafEnd := bag(p.leaf.cert.Raw)
	rootStart, rootEnd := bag(p.root.cert.Raw)
	if leafEnd != rootStart {
		t.Fatalf("the bags at %d-%d and %d-%d are not neighbours", leafStart, leafEnd, rootStart, rootEnd)
	}
	swapped := slices.Concat(data[:leafStart], data[rootStart:rootEnd], data[leafStart:leafEnd], data[rootEnd:])
	return write(t, p.dir, "ca-first.pfx", swapped)
}

func TestPFX_DescribesTheCertificateOfItsKey(t *testing.T) {
	ctx := context.Background()
	eng := NewDefaultEngine()
	p := newPKI(t)
	pfx := caFirstPFX(t, p)

	if s, err := eng.Summary(ctx, pfx, ""); err != nil || !strings.Contains(s.Subject, "leaf.example") {
		t.Errorf("summary: got %+v, %v", s, err)
	}
	if der, err := eng.DERBytes(ctx, pfx, "", ""); err != nil || !bytes.Equal(der, p.leaf.cert.Raw) {
		t.Errorf("DER is not the leaf's: %v", err)
	}
	data, err := os.ReadFile(pfx)
	if err != nil {
		t.Fatal(err)
	}
	first, all, err := ParsePFXCertificates(data, "")
	if err != nil || !first.Equal(p.leaf.cert) || len(all) != 2 || !all[0].Equal(p.leaf.cert) || !all[1].Equal(p.root.cert) {
		t.Errorf("parsed %v, %d certificates, %v", first.Subject, len(all), err)
	}
	printed, err := eng.PFXCertsPEM(ctx, pfx, "")
	if err != nil {
		t.Fatal(err)
	}
	var got [][]byte
	for block, rest := pem.Decode(printed); block != nil; block, rest = pem.Decode(rest) {
		got = append(got, block.Bytes)
	}
	if len(got) != 2 || !bytes.Equal(got[0], p.leaf.cert.Raw) || !bytes.Equal(got[1], p.root.cert.Raw) {
		t.Errorf("PFXCertsPEM returned %d certificates, leaf first: %v", len(got), len(got) > 0 && bytes.Equal(got[0], p.leaf.cert.Raw))
	}
}

// Joined to another file, a byte order mark ends up in front of a BEGIN line
// in the middle, where every reader passes over that block.
func TestByteOrderMarkIsNotCarriedIntoAnOutput(t *testing.T) {
	ctx := context.Background()
	p := newPKI(t)
	bom := func(name string, data []byte) string { return write(t, p.dir, name, slices.Concat(utf8BOM, data)) }
	leaf, ca := bom("b.pem", p.leaf.certPEM()), bom("bca.pem", p.root.certPEM())

	dest := filepath.Join(p.dir, "combined.pem")
	if err := NewDefaultEngine().CombinePEM(ctx, leaf, p.keyPath, dest, ca, ""); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(dest); bytes.Contains(data, utf8BOM) || len(PEMCerts(data)) != 2 || CountKeys(dest) != 1 {
		t.Errorf("combined file:\n%q", data)
	}

	// LibreSSL would leave out the certificate behind the mark.
	rec := &exportRecorder{}
	if _, err := NewEngine(rec).PFXBytes(ctx, leaf, p.keyPath, "pw", ca); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(rec.args, leaf) || slices.Contains(rec.args, ca) {
		t.Errorf("openssl was given a file with a mark: %v", rec.args)
	}
}
