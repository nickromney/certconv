package cert

import (
	"context"
	"crypto/x509"
	"testing"
	"time"
)

func TestCertSummaryValidity(t *testing.T) {
	const layout = "Jan _2 15:04:05 2006 GMT"
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	invalid := func(s string) ValidityNote { return ValidityNote{Text: s, Invalid: true} }

	cases := []struct {
		name                string
		notBefore, notAfter time.Duration
		before, after       ValidityNote
	}{
		{name: "valid", notBefore: -day, notAfter: 59 * day},
		{name: "just outside threshold", notBefore: -day, notAfter: 31 * day},
		{name: "inside threshold", notBefore: -day, notAfter: 31*day - time.Second, after: ValidityNote{Text: "expires in 30 days"}},
		{name: "one day left", notBefore: -day, notAfter: day, after: ValidityNote{Text: "expires in 1 day"}},
		{name: "hours left", notBefore: -day, notAfter: time.Hour, after: ValidityNote{Text: "expires in less than a day"}},
		{name: "just expired", notBefore: -day, notAfter: -time.Second, after: invalid("EXPIRED (less than a day ago)")},
		{name: "long expired", notBefore: -800 * day, notAfter: -671 * day, after: invalid("EXPIRED (671 days ago)")},
		{name: "future", notBefore: day, notAfter: 90 * day, before: invalid("NOT YET VALID")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &CertSummary{
				NotBefore: now.Add(tc.notBefore).Format(layout),
				NotAfter:  now.Add(tc.notAfter).Format(layout),
			}
			before, after := s.Validity(now)
			if before != tc.before {
				t.Errorf("before: got %+v, want %+v", before, tc.before)
			}
			if after != tc.after {
				t.Errorf("after: got %+v, want %+v", after, tc.after)
			}
		})
	}

	before, after := (&CertSummary{NotAfter: "garbage"}).Validity(now)
	if before != (ValidityNote{}) || after != (ValidityNote{}) {
		t.Errorf("unknown dates: got %+v, %+v, want none", before, after)
	}
}

func TestExpiry_NotYetValid(t *testing.T) {
	dir := t.TempDir()
	c := issue(t, "later", nil, issueOptions{tweak: func(c *x509.Certificate) {
		c.NotBefore = time.Now().Add(48 * time.Hour)
		c.NotAfter = time.Now().Add(100 * 24 * time.Hour)
	}})
	now := issue(t, "now", nil, issueOptions{})
	eng := NewDefaultEngine()
	if r, err := eng.Expiry(context.Background(), write(t, dir, "later.pem", c.certPEM()), 30); err != nil || r.Valid || !r.NotYetValid {
		t.Errorf("starts in two days: got %+v, %v", r, err)
	}
	if r, err := eng.Expiry(context.Background(), write(t, dir, "now.pem", now.certPEM()), 0); err != nil || !r.Valid || r.NotYetValid {
		t.Errorf("valid now: got %+v, %v", r, err)
	}
}
