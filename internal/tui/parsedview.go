package tui

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/nickromney/certconv/internal/cert"
)

// renderParsedCert produces a structured text view of a certificate using
// Go's crypto/x509, independent of openssl. It covers all the fields that
// are most useful for quick inspection.
func renderParsedCert(path, password string, engine *cert.Engine, ctx context.Context) (string, error) {
	c, err := loadParsedCert(path, password, engine, ctx)
	if err != nil {
		return "", err
	}
	var v parsedView
	v.identity(c)
	v.validity(c, time.Now())
	v.items("Subject Alternative Names", cert.FormatSANsList(c))
	v.keyAndSignature(c)
	v.lists("Key Usage",
		parsedList{"Key Usage", cert.DescribeKeyUsageList(c.KeyUsage)},
		parsedList{"Extended Key Usage", cert.DescribeExtKeyUsageList(c.ExtKeyUsage)})
	v.basicConstraints(c)
	v.keyIdentifiers(c)
	v.lists("Revocation & AIA",
		parsedList{"OCSP Servers", c.OCSPServer},
		parsedList{"CRL Distribution", c.CRLDistributionPoints},
		parsedList{"Issuer Cert URL", c.IssuingCertificateURL})
	v.section("Fingerprints")
	v.field("SHA-256", cert.FormatCertFingerprint(c))
	var policies []string
	for _, oid := range c.PolicyIdentifiers {
		policies = append(policies, oid.String())
	}
	v.items("Certificate Policies", policies)
	return v.String(), nil
}

func loadParsedCert(path, password string, engine *cert.Engine, ctx context.Context) (*x509.Certificate, error) {
	ft, err := cert.DetectType(path)
	if err != nil {
		return nil, fmt.Errorf("detect type: %w", err)
	}
	switch ft {
	case cert.FileTypePFX:
		pemOut, err := engine.PFXCertsPEM(ctx, path, password)
		if err != nil {
			return nil, err
		}
		return cert.ParseCertBytes(pemOut)
	case cert.FileTypeCert, cert.FileTypeCombined, cert.FileTypeDER:
		return cert.ParseCertFile(path)
	default:
		return nil, fmt.Errorf("parsed view is only available for certificate files")
	}
}

// parsedView writes the view: titled sections of fields and lists. Nothing is
// written for a field, a list or a section that is empty.
type parsedView struct{ strings.Builder }

type parsedList struct {
	name  string
	items []string
}

func (v *parsedView) section(title string) {
	v.WriteString("\n" + title + "\n" + strings.Repeat("-", len(title)) + "\n")
}

func (v *parsedView) field(name string, values ...string) {
	const labelW = 24
	for i, value := range values {
		if len(values) == 1 && value == "" {
			return
		}
		label := ""
		if i == 0 {
			label = name + ":"
		}
		fmt.Fprintf(v, "%-*s %s\n", labelW, label, value)
	}
}

// lists writes a section of lists, if any has an item.
func (v *parsedView) lists(title string, lists ...parsedList) {
	titled := false
	for _, l := range lists {
		if len(l.items) > 0 && !titled {
			v.section(title)
			titled = true
		}
		v.field(l.name, l.items...)
	}
}

// items writes a section of plain lines, if there are any.
func (v *parsedView) items(title string, items []string) {
	if len(items) == 0 {
		return
	}
	v.section(title)
	for _, item := range items {
		v.WriteString("  " + item + "\n")
	}
}

func (v *parsedView) identity(c *x509.Certificate) {
	v.section("Identity")
	v.field("Subject", c.Subject.String())
	v.field("Issuer", c.Issuer.String())
	v.field("Serial", formatSerial(c.SerialNumber.Bytes()))
	if c.Subject.String() == c.Issuer.String() {
		v.field("Self-Signed", "Yes")
	}
}

func (v *parsedView) validity(c *x509.Certificate, now time.Time) {
	v.section("Validity")
	v.field("Not Before", c.NotBefore.Format(time.RFC3339))
	v.field("Not After", c.NotAfter.Format(time.RFC3339))
	before, after := cert.CheckValidity(c.NotBefore, c.NotAfter, now)
	daysLeft := cert.FormatDays(int(c.NotAfter.Sub(now).Hours() / 24))
	switch {
	case after.Invalid:
		v.field("Status", after.Text)
	case before.Invalid:
		v.field("Status", before.Text)
	case after.Text != "":
		v.field("Status", "Expiring soon ("+daysLeft+" left)")
	default:
		v.field("Status", "Valid ("+daysLeft+" left)")
	}
}

func (v *parsedView) keyAndSignature(c *x509.Certificate) {
	v.section("Key & Signature")
	v.field("Public Key Algorithm", cert.PublicKeyAlgorithmName(c))
	v.field("Public Key", describePublicKeyBrief(c))
	v.field("Signature Algorithm", cert.SignatureAlgorithmName(c))
}

func (v *parsedView) basicConstraints(c *x509.Certificate) {
	if !c.IsCA && !c.BasicConstraintsValid {
		return
	}
	v.section("Basic Constraints")
	if !c.IsCA {
		v.field("CA", "No")
		return
	}
	v.field("CA", "Yes")
	if c.MaxPathLen > 0 || c.MaxPathLenZero {
		v.field("Max Path Length", fmt.Sprintf("%d", c.MaxPathLen))
	}
}

func (v *parsedView) keyIdentifiers(c *x509.Certificate) {
	if len(c.AuthorityKeyId) == 0 && len(c.SubjectKeyId) == 0 {
		return
	}
	v.section("Key Identifiers")
	v.field("Subject Key ID", formatHex(c.SubjectKeyId))
	v.field("Authority Key ID", formatHex(c.AuthorityKeyId))
}

func describePublicKeyBrief(c *x509.Certificate) string {
	// Reuse the cert package's existing function via the summary path.
	s := &cert.CertSummary{}
	cert.EnrichSummary(s, c)
	return s.PublicKeyInfo
}

func formatSerial(raw []byte) string {
	return strings.ToUpper(hex.EncodeToString(raw))
}

func formatHex(data []byte) string {
	parts := make([]string, len(data))
	for i, b := range data {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}
