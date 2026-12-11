package cert

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
)

// ChainEntry describes a single certificate in an ordered chain.
type ChainEntry struct {
	Subject      string `json:"subject"`
	Issuer       string `json:"issuer"`
	IsCA         bool   `json:"is_ca"`
	IsSelfSigned bool   `json:"is_self_signed"`
}

// ChainResult holds the ordered chain and any warnings.
type ChainResult struct {
	Certs    []ChainEntry `json:"certs"`
	Warnings []string     `json:"warnings,omitempty"`
}

// OrderChain reads a PEM bundle and returns the certificates ordered from
// leaf → intermediate(s) → root, along with the re-encoded ordered PEM.
func OrderChain(path string) (*ChainResult, []byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return OrderChainFromPEM(data)
}

// OrderChainFromPEM orders certificates from PEM bytes.
func OrderChainFromPEM(data []byte) (*ChainResult, []byte, error) {
	certs, blocks, err := parsePEMCerts(data)
	if err != nil {
		return nil, nil, err
	}
	if len(certs) == 0 {
		return nil, nil, fmt.Errorf("no certificates found in PEM data")
	}

	ordered, warnings := orderCerts(certs)

	result := &ChainResult{
		Warnings: warnings,
	}
	var pemBuf bytes.Buffer
	for _, idx := range ordered {
		c := certs[idx]
		result.Certs = append(result.Certs, ChainEntry{
			Subject:      c.Subject.String(),
			Issuer:       c.Issuer.String(),
			IsCA:         c.IsCA,
			IsSelfSigned: c.Subject.String() == c.Issuer.String(),
		})
		if err := pem.Encode(&pemBuf, blocks[idx]); err != nil {
			return nil, nil, fmt.Errorf("encode PEM: %w", err)
		}
	}

	return result, pemBuf.Bytes(), nil
}

// parsePEMCerts decodes every certificate block (see CertBlockDER) from PEM data.
func parsePEMCerts(data []byte) ([]*x509.Certificate, []*pem.Block, error) {
	var certs []*x509.Certificate
	var blocks []*pem.Block
	rest := data
	for {
		block, r := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = r
		der, ok := CertBlockDER(block)
		if !ok {
			continue
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, fmt.Errorf("parse certificate: %w", err)
		}
		if block.Type != "CERTIFICATE" {
			// Written back out as a plain certificate, which every reader
			// of the ordered chain accepts.
			block = &pem.Block{Type: "CERTIFICATE", Bytes: der}
		}
		certs = append(certs, c)
		blocks = append(blocks, block)
	}
	return certs, blocks, nil
}

// orderCerts returns indices into certs in leaf→intermediate→root order.
// certs must not be empty.
func orderCerts(certs []*x509.Certificate) ([]int, []string) {
	// Index by SubjectKeyId for chain walking. Certificates without one are
	// left out, so an absent AuthorityKeyId never matches.
	skiMap := make(map[string]int)
	for i, c := range certs {
		if len(c.SubjectKeyId) > 0 {
			skiMap[string(c.SubjectKeyId)] = i
		}
	}

	// Index by Subject DN as the fallback.
	subjectMap := make(map[string]int)
	for i, c := range certs {
		subjectMap[c.Subject.String()] = i
	}

	// issuerOf finds the certificate that issued c: AKI → SKI first, then
	// Issuer DN → Subject DN.
	issuerOf := func(c *x509.Certificate) (int, bool) {
		if idx, ok := skiMap[string(c.AuthorityKeyId)]; ok {
			return idx, true
		}
		idx, ok := subjectMap[c.Issuer.String()]
		return idx, ok
	}

	isIssuer := make(map[int]bool)
	for _, c := range certs {
		if idx, ok := issuerOf(c); ok {
			isIssuer[idx] = true
		}
	}

	leaf := leafIndex(certs, isIssuer)

	// Walk the chain from leaf to root.
	ordered := []int{leaf}
	visited := map[int]bool{leaf: true}
	for current := leaf; ; {
		next, ok := issuerOf(certs[current])
		if !ok || visited[next] {
			break
		}
		ordered = append(ordered, next)
		visited[next] = true
		current = next
	}

	// Append any orphan certs not reachable from the leaf.
	var orphans []int
	for i := range certs {
		if !visited[i] {
			orphans = append(orphans, i)
		}
	}
	var warnings []string
	if len(orphans) > 0 {
		warnings = append(warnings, fmt.Sprintf("%d certificate(s) not reachable from leaf (broken chain)", len(orphans)))
		ordered = append(ordered, orphans...)
	}

	return ordered, warnings
}

// leafIndex picks the certificate the chain starts from.
func leafIndex(certs []*x509.Certificate, isIssuer map[int]bool) int {
	// A leaf issued nothing in the bundle and is not self-signed. A bundle can
	// also hold a CA that issued nothing here (an unused intermediate), so an
	// end-entity certificate wins over one of those.
	firstUnused, firstNonCA := -1, -1
	for i, c := range certs {
		if firstNonCA == -1 && !c.IsCA {
			firstNonCA = i
		}
		if isIssuer[i] || c.Subject.String() == c.Issuer.String() {
			continue
		}
		if !c.IsCA {
			return i
		}
		if firstUnused == -1 {
			firstUnused = i
		}
	}
	if firstUnused != -1 {
		return firstUnused
	}
	if firstNonCA != -1 {
		// Only self-signed certificates and issuers: prefer one that is not a CA.
		return firstNonCA
	}
	return 0
}
