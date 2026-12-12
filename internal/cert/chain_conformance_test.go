package cert

import (
	"bufio"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestOrderCerts_MatchesVerifiedModel runs orderCerts on the bundles in
// testdata/chain_order_vectors.txt and requires the order the Dafny model in
// formal/chain_order.dfy produced for each, with a broken-chain warning
// exactly when the model's issuer walk stopped short of the whole bundle.
// The properties the model is proved to have (formal/README.md) carry over to
// orderCerts as far as these vectors reach. Regenerate the file with
// `make proof-vectors` after changing the model.
func TestOrderCerts_MatchesVerifiedModel(t *testing.T) {
	f, err := os.Open("testdata/chain_order_vectors.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	cases := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		bundle, rest, ok := strings.Cut(line, " => ")
		if !ok {
			t.Fatalf("malformed vector %q", line)
		}
		order, walk, ok := strings.Cut(rest, " | ")
		if !ok {
			t.Fatalf("malformed vector %q", line)
		}
		certs := vectorCerts(t, bundle)
		want := vectorInts(t, order)
		walkLen := vectorInts(t, walk)[0]

		got, warnings := orderCerts(certs)
		if !slices.Equal(got, want) {
			t.Errorf("%s: order %v, model %v", bundle, got, want)
		}
		var wantWarnings []string
		if walkLen < len(certs) {
			wantWarnings = []string{fmt.Sprintf("%d certificate(s) not reachable from leaf (broken chain)", len(certs)-walkLen)}
		}
		if !slices.Equal(warnings, wantWarnings) {
			t.Errorf("%s: warnings %q, want %q", bundle, warnings, wantWarnings)
		}
		cases++
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if cases < 1000 {
		t.Fatalf("only %d vectors; the file is truncated", cases)
	}
}

// vectorCerts builds the certificates of one bundle: per certificate
// "subject issuer ski aki ca", with -1 for an absent key identifier.
func vectorCerts(t *testing.T, bundle string) []*x509.Certificate {
	t.Helper()
	var certs []*x509.Certificate
	for _, spec := range strings.Split(bundle, ";") {
		v := vectorInts(t, spec)
		if len(v) != 5 {
			t.Fatalf("malformed certificate %q", spec)
		}
		certs = append(certs, &x509.Certificate{
			Subject:        pkix.Name{CommonName: "n" + strconv.Itoa(v[0])},
			Issuer:         pkix.Name{CommonName: "n" + strconv.Itoa(v[1])},
			SubjectKeyId:   vectorKeyID(v[2]),
			AuthorityKeyId: vectorKeyID(v[3]),
			IsCA:           v[4] == 1,
		})
	}
	return certs
}

func vectorKeyID(k int) []byte {
	if k < 0 {
		return nil
	}
	return []byte("id-" + strconv.Itoa(k))
}

func vectorInts(t *testing.T, s string) []int {
	t.Helper()
	var out []int
	for _, field := range strings.Fields(s) {
		n, err := strconv.Atoi(field)
		if err != nil {
			t.Fatalf("malformed number %q", field)
		}
		out = append(out, n)
	}
	return out
}
