package cert

import (
	"bytes"
	"context"
	"encoding/pem"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// linesOf edits a PEM block line by line.
func linesOf(block []byte, edit func(lines []string) []string) []byte {
	return []byte(strings.Join(edit(strings.Split(strings.TrimSuffix(string(block), "\n"), "\n")), "\n") + "\n")
}

func prefixed(block []byte, prefix string) []byte {
	return linesOf(block, func(l []string) []string {
		for i := range l {
			l[i] = prefix + l[i]
		}
		return l
	})
}

// damages are ways a block gets broken between where it was made and here. Some
// of the results still decode, and some openssl can still read.
var damages = map[string]func(block []byte) []byte{
	"a wrong character":    damaged,
	"indented":             func(b []byte) []byte { return prefixed(b, "  ") },
	"indented with a tab":  func(b []byte) []byte { return prefixed(b, "\t") },
	"quoted in mail":       func(b []byte) []byte { return prefixed(b, "> ") },
	"a dash missing":       func(b []byte) []byte { return b[1:] },
	"only BEGIN indented":  func(b []byte) []byte { return append([]byte(" "), b...) },
	"dashes after missing": func(b []byte) []byte { return bytes.Replace(b, []byte("-----\n"), []byte("---\n"), 1) },
	"all dashes missing":   func(b []byte) []byte { return bytes.ReplaceAll(b, []byte("-----"), nil) },
	"BEGIN in lower case":  func(b []byte) []byte { return bytes.Replace(b, []byte("BEGIN"), []byte("begin"), 1) },
	"a typing error":       func(b []byte) []byte { return bytes.Replace(b, []byte("BEGIN"), []byte("BEGN"), 1) },
	"no BEGIN line":        func(b []byte) []byte { return linesOf(b, func(l []string) []string { return l[1:] }) },
	"no END line":          func(b []byte) []byte { return linesOf(b, func(l []string) []string { return l[:len(l)-1] }) },
	"neither":              func(b []byte) []byte { return linesOf(b, func(l []string) []string { return l[1 : len(l)-1] }) },
	"a line lost":          func(b []byte) []byte { return linesOf(b, func(l []string) []string { return slices.Delete(l, 2, 3) }) },
	"a line twice": func(b []byte) []byte {
		return linesOf(b, func(l []string) []string { return slices.Insert(l, 2, l[1]) })
	},
	"cut short": func(b []byte) []byte { return linesOf(b, func(l []string) []string { return l[:3] }) },
	"no contents": func(b []byte) []byte {
		return linesOf(b, func(l []string) []string { return []string{l[0], l[len(l)-1]} })
	},
	"indented, no contents": func(b []byte) []byte {
		return linesOf(prefixed(b, " "), func(l []string) []string { return []string{l[0], l[len(l)-1]} })
	},
	"END of something else": func(b []byte) []byte { return bytes.Replace(b, []byte("END "), []byte("END X509 "), 1) },
	"a label nobody knows": func(b []byte) []byte {
		return regexp.MustCompile(`(BEGIN|END) [^-]*`).ReplaceAll(b, []byte("$1 SOMETHING"))
	},
	"on one line": func(b []byte) []byte {
		return append(bytes.ReplaceAll(bytes.TrimSpace(b), []byte("\n"), []byte(" ")), '\n')
	},
	"label in lower case": func(b []byte) []byte {
		return regexp.MustCompile(`(BEGIN|END) [^-]*`).ReplaceAllFunc(b, func(m []byte) []byte {
			word, label, _ := bytes.Cut(m, []byte(" "))
			return slices.Concat(word, []byte(" "), bytes.ToLower(label))
		})
	},
	"no dashes, blank lines": func(b []byte) []byte {
		return bytes.ReplaceAll(bytes.ReplaceAll(b, []byte("-----"), nil), []byte("\n"), []byte("\n\n"))
	},
	"in a JSON string": func(b []byte) []byte {
		return append(append([]byte(`  "pem": "`), bytes.ReplaceAll(b, []byte("\n"), []byte(`\n`))...), "\",\n"...)
	},
	"CR line ends": func(b []byte) []byte {
		return append(bytes.ReplaceAll(bytes.TrimSpace(b), []byte("\n"), []byte("\r")), '\n')
	},
}

func TestADamagedFirstItemStopsEverything(t *testing.T) {
	ctx := context.Background()
	p := newPKI(t)
	other := issue(t, "other.example", p.root, issueOptions{})
	otherCert, otherKey := write(t, p.dir, "other.pem", other.certPEM()), write(t, p.dir, "other.key", other.keyPEM(t))

	for label, damage := range damages {
		t.Run(label, func(t *testing.T) {
			dir := t.TempDir()
			certs := write(t, dir, "certs.pem", append(damage(p.leaf.certPEM()), other.certPEM()...))
			keys := write(t, dir, "keys.pem", append(damage(p.leaf.keyPEM(t)), other.keyPEM(t)...))
			dest := filepath.Join(t.TempDir(), "out")
			// With an openssl that would answer anything, only certconv can refuse.
			for _, eng := range []*Engine{NewDefaultEngine(), NewEngine(&scriptedExecutor{answer: func([]string) (string, string, error) {
				return "-----BEGIN PUBLIC KEY-----\nMAA=\n-----END PUBLIC KEY-----\n", "", nil
			}})} {
				for name, op := range map[string]func() error{
					"summary":      func() error { _, err := eng.Summary(ctx, certs, ""); return err },
					"details":      func() error { _, err := eng.Details(ctx, certs, ""); return err },
					"expiry":       func() error { _, err := eng.Expiry(ctx, certs, 0); return err },
					"modulus":      func() error { _, err := eng.RSAModulus(ctx, certs); return err },
					"match":        func() error { _, err := eng.MatchKeyToCert(ctx, certs, otherKey, ""); return err },
					"verify":       func() error { _, err := eng.VerifyChain(ctx, certs, p.rootPath); return err },
					"verify, CA":   func() error { _, err := eng.VerifyChain(ctx, otherCert, certs); return err },
					"lint":         func() error { _, err := LintFile(certs); return err },
					"chain":        func() error { _, _, err := OrderChain(certs); return err },
					"DER":          func() error { return eng.ToDER(ctx, certs, dest, false, "") },
					"DERBytes":     func() error { _, err := eng.DERBytes(ctx, certs, "", ""); return err },
					"CertDER":      func() error { _, err := eng.CertDER(ctx, certs); return err },
					"PFX":          func() error { return eng.ToPFX(ctx, certs, otherKey, dest, "pw", "", "") },
					"PFX, CA":      func() error { return eng.ToPFX(ctx, otherCert, otherKey, dest, "pw", certs, "") },
					"combine":      func() error { return eng.CombinePEM(ctx, certs, otherKey, dest, "", "") },
					"combine, CA":  func() error { return eng.CombinePEM(ctx, otherCert, otherKey, dest, certs, "") },
					"key match":    func() error { _, err := eng.MatchKeyToCert(ctx, otherCert, keys, ""); return err },
					"key DER":      func() error { return eng.ToDER(ctx, keys, dest, true, "") },
					"key PFX":      func() error { return eng.ToPFX(ctx, otherCert, keys, dest, "pw", "", "") },
					"key combine":  func() error { return eng.CombinePEM(ctx, otherCert, keys, dest, "", "") },
					"key type":     func() error { data, _ := os.ReadFile(keys); _, err := firstKeyType(data); return err },
					"key DERBytes": func() error { _, err := eng.DERBytes(ctx, keys, "", ""); return err },
				} {
					err := op()
					if err == nil {
						t.Errorf("%s: answered", name)
						continue
					}
					if kind := map[bool]string{true: "private key 1 (line ", false: "certificate 1 (line "}[strings.HasPrefix(name, "key")]; !strings.Contains(err.Error(), kind) {
						t.Errorf("%s: does not say which: %v", name, err)
					}
					if strings.Contains(err.Error(), "MI") {
						t.Errorf("%s: repeats the contents: %v", name, err)
					}
				}
			}
			if left := listDir(t, filepath.Dir(dest)); len(left) != 0 {
				t.Errorf("wrote %v", left)
			}
		})
	}
}

// The same damage further on concerns only what copies every certificate.
func TestDamageAfterTheChosenItem(t *testing.T) {
	ctx := context.Background()
	eng := NewDefaultEngine()
	p := newPKI(t)
	for label, damage := range damages {
		dir := t.TempDir()
		certs := write(t, dir, "certs.pem", append(p.leaf.certPEM(), damage(p.root.certPEM())...))
		cas := write(t, dir, "ca.pem", append(p.root.certPEM(), damage(p.root.certPEM())...))
		dest := filepath.Join(t.TempDir(), "out")
		for name, op := range map[string]func() error{
			"chain":       func() error { _, _, err := OrderChain(certs); return err },
			"verify, CA":  func() error { _, err := eng.VerifyChain(ctx, p.leafPath, cas); return err },
			"PFX":         func() error { return eng.ToPFX(ctx, certs, p.keyPath, dest, "pw", "", "") },
			"PFX, CA":     func() error { return eng.ToPFX(ctx, p.leafPath, p.keyPath, dest, "pw", cas, "") },
			"combine":     func() error { return eng.CombinePEM(ctx, certs, p.keyPath, dest, "", "") },
			"combine, CA": func() error { return eng.CombinePEM(ctx, p.leafPath, p.keyPath, dest, cas, "") },
		} {
			if err := op(); err == nil || !strings.Contains(err.Error(), "certificate 2") {
				t.Errorf("%s, %s: got %v", label, name, err)
			}
		}
		if left := listDir(t, filepath.Dir(dest)); len(left) != 0 {
			t.Errorf("%s: wrote %v", label, left)
		}
		if m, err := eng.MatchKeyToCert(ctx, certs, p.keyPath, ""); err != nil || !m.Match {
			t.Errorf("%s: the first certificate is sound: got %+v, %v", label, m, err)
		}
	}
}

// What crypto/x509 cannot read may still be a certificate, so openssl is asked.
// A sound certificate before it changes nothing.
func TestALaterCertificateNobodyCanReadIsRefused(t *testing.T) {
	ctx := context.Background()
	eng := NewDefaultEngine()
	p := newPKI(t)
	dir := t.TempDir()
	odd := write(t, p.dir, "odd.pem", append(p.leaf.certPEM(), fakeCertPEM...))
	good := write(t, p.dir, "k1.pem", append(p.leaf.certPEM(), secp256k1Cert...))
	if err := eng.ToPFX(ctx, odd, p.keyPath, filepath.Join(dir, "a"), "pw", "", ""); err == nil || !strings.Contains(err.Error(), "certificate 2") {
		t.Errorf("PFX: got %v", err)
	}
	if err := eng.CombinePEM(ctx, odd, p.keyPath, filepath.Join(dir, "b"), "", ""); err == nil || !strings.Contains(err.Error(), "certificate 2") {
		t.Errorf("combine: got %v", err)
	}
	if err := eng.CombinePEM(ctx, good, p.keyPath, filepath.Join(dir, "c"), "", ""); err != nil {
		t.Errorf("combine, readable by openssl only: %v", err)
	}
}

// Text around the blocks, and blocks taken out on purpose, are not damage.
func TestTextAroundTheBlocksIsPassedOver(t *testing.T) {
	leaf := issue(t, "leaf", nil, issueOptions{})
	second := issue(t, "second", nil, issueOptions{})
	want, key := leaf.certPEM(), leaf.keyPEM(t)
	const digest = "n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=\n"
	rows := ""
	for _, c := range "=/+-*#~A" {
		rows += strings.Repeat(strings.Repeat(string(c), 64)+"\n", 2)
	}
	rows += "/usr/local/share/certificates/production/leaf/current\n/usr/local/share/certificates/production/root/current\n"
	for label, data := range map[string][]byte{
		"alone":                  want,
		"no final newline":       bytes.TrimSpace(want),
		"spaces after":           bytes.ReplaceAll(want, []byte("\n"), []byte("  \n")),
		"blank lines in it":      bytes.ReplaceAll(want, []byte("\n"), []byte("\n\n")),
		"Windows":                bytes.ReplaceAll(want, []byte("\n"), []byte("\r\n")),
		"a mark":                 slices.Concat(utf8BOM, want),
		"a mark after a key":     slices.Concat(key, utf8BOM, want),
		"bag attributes":         slices.Concat([]byte("Bag Attributes\n    localKeyID: 01 02\n    friendlyName: BEGIN CERTIFICATE\nsubject=CN=leaf\nissuer=CN=root\n"), want),
		"a heading":              slices.Concat([]byte("# The certificate\n=== BEGIN CERTIFICATE ===\n--- Begin Certificate ---\n"), want),
		"a mention":              slices.Concat([]byte("Copy everything from -----BEGIN CERTIFICATE----- to\n-----END CERTIFICATE----- inclusive:\n"), want),
		"commented out":          slices.Concat(prefixed(second.certPEM(), "#"), prefixed(second.certPEM(), "# "), want),
		"digests":                slices.Concat([]byte(strings.Repeat("0123456789abcdef", 4)+"\n"+strings.Repeat("0123456789ABCDEF", 4)+"\nn4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=\n"), want),
		"other blocks":           slices.Concat(pem.EncodeToMemory(&pem.Block{Type: "DH PARAMETERS", Bytes: []byte{0x30, 0}}), key, want),
		"a chosen prefix":        slices.Concat([]byte("certificate text, serial 0A:0B\n"), want, []byte("the end\n"), second.certPEM()),
		"mentions":               slices.Concat([]byte("starts with -----BEGIN CERTIFICATE-----\nas the first line\n-----BEGIN CERTIFICATE----- comes first\nand so on\nBEGIN CERTIFICATE\nis the text\n"), want),
		"END after a digest":     slices.Concat([]byte(digest+"up to -----END CERTIFICATE----- inclusive\nEND CERTIFICATE\n"), want),
		"heading after a digest": slices.Concat([]byte(digest+"--- Begin Certificate ---\n"), want),
		"rows":                   slices.Concat([]byte(rows), want, []byte(rows)),
		"digests, Base64":        slices.Concat([]byte("sha256\n"+digest+digest+"MIIBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEAn4bQgYhM\n"), want),
		"a heading and text":     slices.Concat([]byte("--- Begin Certificate ---\nsubject=/CN=leafleafleafleafleaf\n/etc/ssl/certs/leafleafleaf\n"), want),
		"a heading and rows":     slices.Concat([]byte("--- Begin Certificate ---\n"+rows), want),
		"a heading at the end":   slices.Concat(want, []byte("--- Begin Certificate ---\n"+rows)),
		"a heading, own label":   slices.Concat([]byte("--- BEGIN PRODUCTION ---\n/etc/ssl/certs/leafleafleaf\n"+rows), want),
		"mentions of both ends":  slices.Concat([]byte("-----BEGIN CERTIFICATE----- comes first\n-----END CERTIFICATE----- last\nBEGIN CERTIFICATE\nis there and\n-----END CERTIFICATE----- too\n"+strings.Repeat("0123456789abcdef", 4)+"\n-----END CERTIFICATE-----\n"), want),
		"a name in dashes":       slices.Concat([]byte("    friendlyName: -----BEGIN CERTIFICATE-----\nsubject=/CN=leafleafleafleafleaf\n"), want),
		"signed message":         slices.Concat([]byte("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nhello\n"+pgpSignature), want),
		"other tools' blocks":    slices.Concat(otherBlock("SM2 PARAMETERS"), otherBlock("AGE ENCRYPTED FILE"), otherBlock("SOMETHING"), want),
		"END of another block":   slices.Concat([]byte(digest+"-----END X509 CRL-----\n-----END CERTIFICATE-----\n"), want),
	} {
		it, err := firstItem(pemItems(data), itemCert)
		if err != nil || !bytes.Equal(it.pem(), want) {
			t.Errorf("%s: got %q, %v", label, it.label, err)
		}
	}
	if items := pemItems([]byte("nothing here\n")); items != nil {
		t.Errorf("found %v", items)
	}
}

const pgpSignature = "-----BEGIN PGP SIGNATURE-----\n\niQEzBAEBCAAdFiEEn4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg\n=abcd\n-----END PGP SIGNATURE-----\n"

func otherBlock(label string) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: label, Bytes: []byte(strings.Repeat("other", 30))})
}

// A header of a block may start with any word.
func TestAHeaderThatStartsWithEnd(t *testing.T) {
	leaf := issue(t, "leaf", nil, issueOptions{})
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"End date": "2030"}, Bytes: leaf.cert.Raw})
	if it, err := firstItem(pemItems(block), itemCert); err != nil || !bytes.Equal(it.block.Bytes, leaf.cert.Raw) {
		t.Error(err)
	}
}

// combine copies certificates and the one key. Anything else may be a secret,
// whatever its label says.
func TestCombine_LeavesOutEveryOtherBlock(t *testing.T) {
	p := newPKI(t)
	leaf, key, root := p.leaf.certPEM(), p.leaf.keyPEM(t), p.root.certPEM()
	secret, _ := pem.Decode(p.root.keyPEM(t))
	ssh := append([]byte("openssh-key-v1\x00"), strings.Repeat("k", 90)...)
	block := func(label string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: label, Bytes: der}) }
	for label, other := range map[string][]byte{
		"OpenVPN Static key V1": []byte("-----BEGIN OpenVPN Static key V1-----\n" + strings.Repeat("0123456789abcdef0123456789abcdef\n", 16) + "-----END OpenVPN Static key V1-----\n"),
		"OPENSSH KEY":           block("OPENSSH KEY", ssh),
		"AGE ENCRYPTED FILE":    otherBlock("AGE ENCRYPTED FILE"),
		"PGP SIGNATURE":         []byte(pgpSignature),
		"SSH2 PUBLIC KEY":       []byte("---- BEGIN SSH2 PUBLIC KEY ----\nComment: x\nAAAA\n---- END SSH2 PUBLIC KEY ----\n"),
		"EC PARAMETERS":         block("EC PARAMETERS", secret.Bytes),
		"PKCS7":                 block("PKCS7", secret.Bytes),
		"CERTIFICATE REQUEST":   block("CERTIFICATE REQUEST", secret.Bytes),
		"PUBLIC KEY":            block("PUBLIC KEY", secret.Bytes),
		"DH PARAMETERS":         block("DH PARAMETERS", []byte{0x30, 0}),
		"X509 CRL":              []byte("-----BEGIN X509 CRL-----\nnot whole\n"),
	} {
		dir := t.TempDir()
		dest := filepath.Join(dir, "out.pem")
		certs, keys, cas := write(t, dir, "c.pem", slices.Concat(other, leaf)), write(t, dir, "k.pem", slices.Concat(other, key, other)), write(t, dir, "ca.pem", slices.Concat(other, root))
		if err := NewDefaultEngine().CombinePEM(context.Background(), certs, keys, dest, cas, ""); err != nil {
			t.Errorf("%s: %v", label, err)
			continue
		}
		if got, _ := os.ReadFile(dest); !bytes.Equal(got, slices.Concat(leaf, key, root)) {
			t.Errorf("%s: got\n%s", label, got)
		}
		if got := OtherBlocks(certs); !slices.Equal(got, []string{label}) {
			t.Errorf("%s: named %q", label, got)
		}
		if got := OtherBlocks(dest); got != nil {
			t.Errorf("%s: the output has %q", label, got)
		}
	}
	// Nor is a key copied as a certificate.
	bad := write(t, p.dir, "bad.pem", slices.Concat(leaf, block("CERTIFICATE", secret.Bytes)))
	if err := NewDefaultEngine().CombinePEM(context.Background(), bad, p.keyPath, filepath.Join(p.dir, "bad.out"), "", ""); err == nil {
		t.Error("a key labelled as a certificate: no error")
	}
}

// One of each kind of certificate and key starts as certconv expects, and what
// only looks similar does not.
func TestStartsItem(t *testing.T) {
	ctx := context.Background()
	leaf := issue(t, "leaf", nil, issueOptions{})
	for label, der := range map[string][]byte{
		"certificate":   leaf.cert.Raw,
		"PKCS#8 key":    mustDER(t, "genpkey", "-algorithm", "ED25519"),
		"EC key":        mustDER(t, "ecparam", "-name", "prime256v1", "-genkey", "-noout"),
		"RSA key":       mustDER(t, "genrsa", "-traditional", "2048"),
		"encrypted key": mustDER(t, "genpkey", "-algorithm", "ED25519", "-aes256", "-pass", "pass:pw"),
	} {
		for _, quote := range []string{"", "  ", "> ", "\\n"} {
			if !startsItem([]byte(quote + encodeBase64(der))) {
				t.Errorf("%s after %q: not seen", label, quote)
			}
		}
	}
	pub, _, err := (&OSExecutor{}).RunWithExtraFiles(ctx, []ExtraFile{{Data: leaf.certPEM(), Stdin: true}}, "x509", "-pubkey", "-noout")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pub)
	for label, text := range map[string]string{
		"public key": encodeBase64(block.Bytes),
		"request":    encodeBase64(mustDER(t, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", filepath.Join(t.TempDir(), "k"), "-subj", "/CN=x")),
		"short":      "MIIB",
		"rows":       strings.Repeat("=", 64),
		"zeroes":     strings.Repeat("A", 64),
		"PFX":        encodeBase64([]byte{0x30, 0x82, 5, 0, 2, 1, 3, 0x30, 0x82, 4, 0, 0}),
	} {
		if startsItem([]byte(text)) {
			t.Errorf("%s: taken for a certificate or key", label)
		}
	}
	pkcs5 := "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01"
	for der, want := range map[string]bool{
		"\x30\x05\x02\x01\x00\x02": true, "\x30\x05\x02\x01\x01\x04": true, "\x30\x05\x02\x01\x00\x30": true,
		"\x30\x05\x02\x01\x00\x05": false, "\x30\x05\x02\x01\x00": false, "\x30\x05\x02\x01\x02\x30": false,
		"\x30\x7f\x30\x7f\xa0": true, "\x30\x81\xff\x30\x81\xff\xa0": true, "\x30\x82\x01\xff\x30\x82\x01\xff\xa0": true, "\x30\x83\x01\x01\xff\x30\x82\x01\xff\xa0": true,
		"\x30\x84\x01\x01\x01\xff\x30\x82\x01\xff\xa0": false, "\x30\x80\x30\x80\xa0": false, "\x31\x7f\x30\x7f\xa0": false, "\x30\x7f\x31\x7f\xa0": false,
		"\x30\x7f\x30\x7f\x02\x01\x05": true, "\x30\x7f\x30\x7f\x02\x02\x00\x80": true, "\x30\x7f\x30\x7f\x02\x01\x00": false, "\x30\x7f\x30\x7f\x04": false,
		"\x30\x7f\x30\x7f" + pkcs5 + "\x05": true, "\x30\x7f\x30\x7f" + pkcs5 + "\x0c": true, "\x30\x7f\x30\x7f" + pkcs5 + "\x01": false, "\x30\x7f\x30\x7f" + pkcs5: false,
		"\x30\x7f\x30\x7f\x04" + pkcs5[1:] + "\x05": false, "\x30\x7f\x30\x7f\x06\x09\x2b" + pkcs5[3:] + "\x05": false,
		"\x30": false, "\x30\x00": false, "\x30\x81": false, "\x30\x7f\x30\x7f": false, "": false,
	} {
		if derStart([]byte(der)) != want {
			t.Errorf("%x: want %v", der, want)
		}
	}
	for n := range 14 { // cut anywhere: no panic
		derStart(leaf.cert.Raw[:n])
	}
}

// mustDER returns what is in the last PEM block openssl prints.
func mustDER(t *testing.T, args ...string) []byte {
	t.Helper()
	out, stderr, err := (&OSExecutor{}).Run(context.Background(), args...)
	block, _ := pem.Decode(out)
	if err != nil || block == nil {
		t.Fatalf("openssl %v: %v\n%s", args, err, stderr)
	}
	return block.Bytes
}

func TestPEMItems_KindAndPlace(t *testing.T) {
	leaf := issue(t, "leaf", nil, issueOptions{})
	text := "intro\n" + fakeCertPEM + "\n" + unencryptedKey + encryptedKey +
		"-----BEGIN OPENSSH PRIVATE KEY-----\nMAA=\n-----END OPENSSH PRIVATE KEY-----\n" +
		"-----BEGIN PUBLIC KEY-----\nMAA=\n-----END PUBLIC KEY-----\n" +
		"-----BEGIN DSA PRIVATE KEY-----\nMAA=\n-----END DSA PRIVATE KEY-----\n" +
		"-----BEGIN NETSCAPE CERTIFICATE-----\nMAA=\n-----END NETSCAPE CERTIFICATE-----\n" +
		"-----BEGIN X509 CRL-----\nMAA=\n-----END X509 CRL-----\n" +
		"-----BEGIN OpenVPN Static key V1-----\nMAA=\n-----END OpenVPN Static key V1-----\n" +
		"n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=\n-----END PRIVATE KEY-----\n" +
		"text\nMC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF\nn4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=\n" +
		"BEGIN PRIVATE KEY\n\nMC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF\n"
	want := []struct {
		kind  itemKind
		line  int
		sound bool
	}{{itemCert, 2, true}, {itemKey, 6, true}, {itemKey, 9, true}, {itemForeignKey, 12, true}, {itemPublicKey, 15, true}, {itemKey, 18, false}, {itemCert, 21, false}, {itemOther, 24, true}, {itemOther, 27, true}, {itemKey, 30, false}, {itemUnclear, 33, false}, {itemKey, 35, false}}
	items := pemItems([]byte(text))
	if len(items) != len(want) {
		t.Fatalf("got %d items: %v", len(items), items)
	}
	for i, w := range want {
		if it := items[i]; it.kind != w.kind || it.line != w.line || (it.err == nil) != w.sound || (it.block != nil) != w.sound {
			t.Errorf("item %d: got %v at line %d, %v", i+1, it.kind, it.line, it.err)
		}
	}
	// A key that is encrypted in the old way is not DER.
	old := "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nq83v\n-----END RSA PRIVATE KEY-----\n"
	if it, err := firstItem(pemItems([]byte(old)), itemKey); err != nil || it.block.Headers["DEK-Info"] == "" {
		t.Errorf("old encryption: got %+v, %v", it, err)
	}
	// A certificate with something after its end is not that certificate.
	long := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: append(bytes.Clone(leaf.cert.Raw), 0)})
	if _, err := firstItem(pemItems(long), itemCert); err == nil {
		t.Error("a byte too many: no error")
	}
}

// openssl reads the items certconv chose and is never told the name of a file
// that holds more.
func TestOpenSSLIsNeverGivenThePEMFile(t *testing.T) {
	ctx := context.Background()
	p := newPKI(t)
	other := issue(t, "other", nil, issueOptions{ca: true})
	certs := write(t, p.dir, "both.pem", slices.Concat(p.leaf.certPEM(), other.certPEM()))
	keys := write(t, p.dir, "both.key", slices.Concat(p.leaf.keyPEM(t), other.keyPEM(t)))
	odd := write(t, p.dir, "odd.pem", []byte(fakeCertPEM+string(other.certPEM())))
	exec := &recordingExecutor{}
	eng := NewEngine(exec)
	dir := t.TempDir()
	for _, op := range []func() error{
		func() error { _, err := eng.Details(ctx, certs, ""); return err },
		func() error { _, err := eng.Expiry(ctx, certs, 0); return err },
		func() error { _, err := eng.MatchKeyToCert(ctx, certs, keys, ""); return err },
		func() error { _, err := eng.VerifyChain(ctx, certs, p.rootPath); return err },
		func() error { return eng.ToDER(ctx, keys, filepath.Join(dir, "k.der"), true, "") },
		func() error { return eng.ToPFX(ctx, certs, keys, filepath.Join(dir, "a.pfx"), "pw", p.rootPath, "") },
		func() error { return eng.CombinePEM(ctx, certs, keys, filepath.Join(dir, "a.pem"), "", "") },
	} {
		if err := op(); err != nil {
			t.Error(err)
		}
	}
	_, _ = eng.RSAModulus(ctx, certs) // not RSA
	_, _ = eng.Summary(ctx, odd, "")  // openssl is asked, since Go cannot read it
	if len(exec.calls) < 9 {
		t.Fatalf("openssl was run %d times", len(exec.calls))
	}
	for _, call := range exec.calls {
		for _, arg := range call.args {
			if slices.Contains([]string{certs, keys, odd}, arg) || strings.Contains(arg, "/dev/") {
				t.Errorf("openssl %v is given the file", call.args)
			}
		}
		for _, f := range call.files {
			if n := bytes.Count(f.Data, []byte("BEGIN")); n > 1 && (call.args[0] != "pkcs12" || !f.Stdin) {
				t.Errorf("openssl %v is given %d blocks", call.args, n)
			}
		}
	}
}

func TestToDER_KeyAmongLongLines(t *testing.T) {
	p := newPKI(t)
	path := write(t, p.dir, "long.key", slices.Concat([]byte(strings.Repeat("x", 70_000)+"\n"), p.leaf.keyPEM(t)))
	if err := NewDefaultEngine().ToDER(context.Background(), path, filepath.Join(t.TempDir(), "k.der"), true, ""); err != nil {
		t.Error(err)
	}
}
