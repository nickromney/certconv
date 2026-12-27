package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nickromney/certconv/test/testutil"
)

type issued struct {
	name string
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

type issueOptions struct {
	ca bool
	// tweak adjusts the template before signing.
	tweak func(*x509.Certificate)
	// keyID is the subject key identifier; empty leaves it out. A child links
	// to its parent by key identifier only when the parent has one here.
	keyID string
}

// issue creates a certificate named cn signed by parent, or self-signed when
// parent is nil.
func issue(t *testing.T, cn string, parent *issued, opts issueOptions) *issued {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  opts.ca,
		BasicConstraintsValid: true,
		SubjectKeyId:          []byte(opts.keyID),
	}
	if opts.ca {
		tmpl.KeyUsage = x509.KeyUsageCertSign
	}
	if opts.tweak != nil {
		opts.tweak(tmpl)
	}
	signer, signerKey := tmpl, key
	if parent != nil {
		// Sign against a copy that carries a key identifier only if the test
		// asked for one, so the child's authority key identifier follows suit.
		p := *parent.cert
		if !strings.HasPrefix(string(p.SubjectKeyId), "id-") {
			p.SubjectKeyId = nil
		}
		signer, signerKey = &p, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &issued{name: cn, cert: c, key: key}
}

func (c *issued) certPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.cert.Raw})
}

func (c *issued) keyPEM(t *testing.T) []byte {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(c.key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

// write puts data in a new file under dir and returns its path.
func write(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func bundle(certs ...*issued) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.cert.Raw})...)
	}
	return out
}

func names(certs ...*issued) []string {
	var out []string
	for _, c := range certs {
		out = append(out, "CN="+c.name)
	}
	return out
}

// orderedNames runs OrderChainFromPEM and checks what must hold for any
// input: the result and the PEM agree, and every certificate that went in
// comes out exactly once.
func orderedNames(t *testing.T, in ...*issued) ([]string, []string) {
	t.Helper()
	res, pemOut, err := OrderChainFromPEM(bundle(in...))
	if err != nil {
		t.Fatal(err)
	}
	var subjects []string
	for _, entry := range res.Certs {
		subjects = append(subjects, entry.Subject)
	}

	var fromPEM []string
	rest := pemOut
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			t.Fatalf("ordered PEM holds a %s block", block.Type)
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		fromPEM = append(fromPEM, c.Subject.String())
	}
	if !slices.Equal(subjects, fromPEM) {
		t.Fatalf("result lists %v but the PEM holds %v", subjects, fromPEM)
	}

	want := names(in...)
	slices.Sort(want)
	got := slices.Clone(subjects)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("certificates were lost or repeated: in %v, out %v", want, got)
	}
	return subjects, res.Warnings
}

func permutations[T any](items []T) [][]T {
	if len(items) <= 1 {
		return [][]T{slices.Clone(items)}
	}
	var out [][]T
	for i := range items {
		rest := slices.Concat(items[:i], items[i+1:])
		for _, p := range permutations(rest) {
			out = append(out, append([]T{items[i]}, p...))
		}
	}
	return out
}

// README.md: "Order PEM bundles into proper chain order (leaf to root)".
//
// For a complete chain the answer does not depend on the order the
// certificates arrive in, nor on whether they link by key identifier or only
// by name.
func TestOrderChain_AnyInputOrderGivesLeafToRoot(t *testing.T) {
	for _, linkByKeyID := range []bool{true, false} {
		id := func(s string) string {
			if linkByKeyID {
				return "id-" + s
			}
			return ""
		}
		root := issue(t, "root", nil, issueOptions{ca: true, keyID: id("root")})
		int1 := issue(t, "int1", root, issueOptions{ca: true, keyID: id("int1")})
		int2 := issue(t, "int2", int1, issueOptions{ca: true, keyID: id("int2")})
		leaf := issue(t, "leaf", int2, issueOptions{keyID: id("leaf")})

		if linkByKeyID != (len(leaf.cert.AuthorityKeyId) > 0) {
			t.Fatalf("fixture is wrong: linkByKeyID=%v but leaf authority key id is %q", linkByKeyID, leaf.cert.AuthorityKeyId)
		}

		for _, chain := range [][]*issued{
			{leaf, int2, int1, root},
			{leaf, int2, int1},
			{int2, int1, root}, // no end-entity: the lowest CA leads
			{leaf, int2},
		} {
			want := names(chain...)
			for _, in := range permutations(chain) {
				got, warnings := orderedNames(t, in...)
				if !slices.Equal(got, want) {
					t.Errorf("key ids %v, input %v: got %v, want %v", linkByKeyID, names(in...), got, want)
				}
				if len(warnings) != 0 {
					t.Errorf("key ids %v, input %v: unexpected warnings %v", linkByKeyID, names(in...), warnings)
				}
			}
		}
	}
}

func TestOrderChain_ReportsEachEntry(t *testing.T) {
	root := issue(t, "root", nil, issueOptions{ca: true})
	leaf := issue(t, "leaf", root, issueOptions{})
	res, _, err := OrderChainFromPEM(bundle(root, leaf))
	if err != nil {
		t.Fatal(err)
	}
	want := []ChainEntry{
		{Subject: "CN=leaf", Issuer: "CN=root", IsCA: false, IsSelfSigned: false},
		{Subject: "CN=root", Issuer: "CN=root", IsCA: true, IsSelfSigned: true},
	}
	if !slices.Equal(res.Certs, want) {
		t.Errorf("got %+v, want %+v", res.Certs, want)
	}
}

func TestOrderChain_BrokenChainKeepsEveryCertificateAndWarns(t *testing.T) {
	for _, linkByKeyID := range []bool{true, false} {
		id := func(s string) string {
			if linkByKeyID {
				return "id-" + s
			}
			return ""
		}
		root := issue(t, "root", nil, issueOptions{ca: true, keyID: id("root")})
		missing := issue(t, "missing", root, issueOptions{ca: true, keyID: id("missing")})
		leaf := issue(t, "leaf", missing, issueOptions{keyID: id("leaf")})
		other := issue(t, "other-root", nil, issueOptions{ca: true, keyID: id("other")})

		for _, in := range permutations([]*issued{leaf, root}) {
			got, warnings := orderedNames(t, in...)
			if want := names(leaf, root); !slices.Equal(got, want) {
				t.Errorf("input %v: got %v, want %v", names(in...), got, want)
			}
			if want := []string{"1 certificate(s) not reachable from leaf (broken chain)"}; !slices.Equal(warnings, want) {
				t.Errorf("input %v: warnings %v, want %v", names(in...), warnings, want)
			}
		}

		// Two strays: the count is of certificates, and they keep input order.
		got, warnings := orderedNames(t, other, root, leaf)
		if want := names(leaf, other, root); !slices.Equal(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
		if want := []string{"2 certificate(s) not reachable from leaf (broken chain)"}; !slices.Equal(warnings, want) {
			t.Errorf("warnings %v, want %v", warnings, want)
		}
	}
}

// A CA bundle often carries intermediates that did not issue this leaf (an
// RSA and an ECC intermediate, or a superseded one with the same name). The
// end-entity certificate still leads, and the key identifier decides which
// intermediate is its issuer when two share a name.
func TestOrderChain_UnusedIntermediateDoesNotDisplaceTheLeaf(t *testing.T) {
	root := issue(t, "root", nil, issueOptions{ca: true, keyID: "id-root"})
	current := issue(t, "intermediate", root, issueOptions{ca: true, keyID: "id-current"})
	superseded := issue(t, "intermediate", root, issueOptions{ca: true, keyID: "id-superseded"})
	leaf := issue(t, "leaf", current, issueOptions{keyID: "id-leaf"})

	for _, in := range permutations([]*issued{root, current, superseded, leaf}) {
		res, pemOut, err := OrderChainFromPEM(bundle(in...))
		if err != nil {
			t.Fatal(err)
		}
		var ordered []*x509.Certificate
		rest := pemOut
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			ordered = append(ordered, c)
		}
		want := []*x509.Certificate{leaf.cert, current.cert, root.cert, superseded.cert}
		if !slices.EqualFunc(ordered, want, (*x509.Certificate).Equal) {
			var got []string
			for _, c := range ordered {
				got = append(got, c.Subject.String()+"/"+string(c.SubjectKeyId))
			}
			t.Errorf("input %v: got %v, want leaf, current intermediate, root, superseded intermediate", names(in...), got)
		}
		if want := []string{"1 certificate(s) not reachable from leaf (broken chain)"}; !slices.Equal(res.Warnings, want) {
			t.Errorf("input %v: warnings %v, want %v", names(in...), res.Warnings, want)
		}
	}
}

func TestOrderChain_WithoutAnIssuedLeaf(t *testing.T) {
	rootA := issue(t, "root-a", nil, issueOptions{ca: true})
	rootB := issue(t, "root-b", nil, issueOptions{ca: true})
	selfSignedServer := issue(t, "dev.local", nil, issueOptions{})

	t.Run("a self-signed end-entity certificate leads", func(t *testing.T) {
		for _, in := range permutations([]*issued{rootA, selfSignedServer, rootB}) {
			got, _ := orderedNames(t, in...)
			if got[0] != "CN=dev.local" {
				t.Errorf("input %v: got %v, want CN=dev.local first", names(in...), got)
			}
		}
	})

	t.Run("unrelated self-signed certificates keep their input order", func(t *testing.T) {
		otherServer := issue(t, "staging.local", nil, issueOptions{})
		for _, in := range slices.Concat(permutations([]*issued{rootA, rootB}), permutations([]*issued{selfSignedServer, otherServer})) {
			got, warnings := orderedNames(t, in...)
			if want := names(in...); !slices.Equal(got, want) {
				t.Errorf("got %v, want %v", got, want)
			}
			if want := []string{"1 certificate(s) not reachable from leaf (broken chain)"}; !slices.Equal(warnings, want) {
				t.Errorf("warnings %v, want %v", warnings, want)
			}
		}
	})

	t.Run("one certificate is returned as it is", func(t *testing.T) {
		for _, only := range []*issued{rootA, selfSignedServer} {
			got, warnings := orderedNames(t, only)
			if !slices.Equal(got, names(only)) || len(warnings) != 0 {
				t.Errorf("got %v with warnings %v", got, warnings)
			}
		}
	})
}

// A combined PEM holds a private key. Ordering a chain must never carry it
// into the output.
func TestOrderChain_DropsEverythingThatIsNotACertificate(t *testing.T) {
	pair := testutil.MakeCertPair(t)
	combined := testutil.MakeCombinedPEM(t, pair.CertPath, pair.KeyPath)

	res, pemOut, err := OrderChain(combined)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Certs) != 1 {
		t.Fatalf("got %d certificates, want 1", len(res.Certs))
	}
	if strings.Contains(string(pemOut), "PRIVATE KEY") {
		t.Fatal("ordered output contains the private key")
	}
	want, err := ParseCertFile(pair.CertPath)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseCertBytes(pemOut)
	if err != nil || !got.Equal(want) {
		t.Errorf("ordered output is not the input certificate: %v", err)
	}
}

func TestOrderChain_SkipsOtherBlocksWhereverTheyAre(t *testing.T) {
	root := issue(t, "root", nil, issueOptions{ca: true})
	leaf := issue(t, "leaf", root, issueOptions{})
	mixed := slices.Concat(leaf.keyPEM(t), root.certPEM(), []byte("some text\n"), leaf.keyPEM(t), leaf.certPEM(), leaf.keyPEM(t))

	res, pemOut, err := OrderChainFromPEM(mixed)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Certs) != 2 || res.Certs[0].Subject != "CN=leaf" || res.Certs[1].Subject != "CN=root" {
		t.Errorf("got %+v", res.Certs)
	}
	if want := slices.Concat(leaf.certPEM(), root.certPEM()); string(pemOut) != string(want) {
		t.Errorf("ordered PEM is not exactly the two certificates:\n%s", pemOut)
	}
}

func TestOrderChain_RejectsACorruptCertificateBlock(t *testing.T) {
	root := issue(t, "root", nil, issueOptions{ca: true})
	corrupt := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not a certificate")})
	_, _, err := OrderChainFromPEM(append(bundle(root), corrupt...))
	if err == nil || !strings.Contains(err.Error(), "parse certificate") {
		t.Fatalf("got %v, want a parse error", err)
	}
}

// chain writes a certificate block back as it was, RFC 1421 headers included.
func TestOrderChain_KeepsPEMHeaders(t *testing.T) {
	root := issue(t, "root", nil, issueOptions{ca: true})
	block := &pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"Comment": "issued by ops"}, Bytes: root.cert.Raw}
	want := pem.EncodeToMemory(block)
	_, got, err := OrderChainFromPEM(want)
	if err != nil || string(got) != string(want) {
		t.Errorf("got %v\n%s\nwant\n%s", err, got, want)
	}
}
