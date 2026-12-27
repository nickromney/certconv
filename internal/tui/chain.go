package tui

import (
	"crypto/x509"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/nickromney/certconv/internal/cert"
)

func chainSummaryForFile(path string) (string, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}

	return chainSummaryFromBytes(data)
}

func chainSummaryFromBytes(data []byte) (string, bool) {
	// Lenient: show what can be read and skip what cannot.
	var certs []*x509.Certificate
	for _, l := range cert.CertsIn(data) {
		if l.Err == nil {
			certs = append(certs, l.Cert)
		}
	}
	if len(certs) == 0 {
		return "", false
	}

	var b strings.Builder
	if len(certs) == 1 {
		b.WriteString("Chain: 1 certificate\n")
	} else {
		fmt.Fprintf(&b, "Chain: %d certificates\n", len(certs))
	}
	b.WriteString("\n")

	for i, c := range certs {
		fmt.Fprintf(&b, "%d. Subject: %s\n", i+1, c.Subject.String())
		fmt.Fprintf(&b, "   Issuer:  %s\n", c.Issuer.String())
		fmt.Fprintf(&b, "   Not After: %s\n", c.NotAfter.Format(time.RFC3339))
		b.WriteString("\n")
	}

	return strings.TrimRight(b.String(), "\n"), true
}
