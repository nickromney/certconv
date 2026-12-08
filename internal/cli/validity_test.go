package cli

import (
	"testing"
	"time"

	"github.com/nickromney/certconv/internal/cert"
)

func TestValidityStatus(t *testing.T) {
	saved := outOpt
	t.Cleanup(func() { outOpt = saved })
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name, notBefore, notAfter, plain, color string
	}{
		{"valid", "Feb  5 15:53:38 2026 GMT", "Feb  5 15:53:38 2027 GMT", "", ""},
		{"expired", "Feb  5 15:53:38 2024 GMT", "Dec  8 11:00:00 2026 GMT", "EXPIRED (less than a day ago)", "\033[0;31mEXPIRED (less than a day ago)\033[0m"},
		{"soon", "Feb  5 15:53:38 2026 GMT", "Dec 20 15:53:38 2026 GMT", "expires in 12 days", "\033[0;33mexpires in 12 days\033[0m"},
		{"future and short-lived", "Dec 10 00:00:00 2026 GMT", "Dec 20 15:53:38 2026 GMT", "NOT YET VALID", "\033[0;31mNOT YET VALID\033[0m"},
		{"no dates", "", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &cert.CertSummary{NotBefore: tc.notBefore, NotAfter: tc.notAfter}
			outOpt.color = false
			if got := validityStatus(s, now); got != tc.plain {
				t.Errorf("plain: got %q, want %q", got, tc.plain)
			}
			outOpt.color = true
			if got := validityStatus(s, now); got != tc.color {
				t.Errorf("colour: got %q, want %q", got, tc.color)
			}
		})
	}
}
