package cert

import (
	"fmt"
	"time"
)

// expiringSoonDays is how many days before expiry a certificate gets a warning.
const expiringSoonDays = 30

// ValidityNote flags a validity date that needs attention. The zero value means
// there is nothing to flag.
type ValidityNote struct {
	Text    string
	Invalid bool // not valid now, rather than expiring soon
}

// CheckValidity returns the notes for a certificate's validity dates. A zero
// date is unknown and gets no note.
func CheckValidity(notBefore, notAfter, now time.Time) (before, after ValidityNote) {
	if !notBefore.IsZero() && now.Before(notBefore) {
		before = ValidityNote{Text: "NOT YET VALID", Invalid: true}
	}
	if !notAfter.IsZero() {
		// Compare times, not whole days: a certificate that expired an hour ago
		// has zero days left but is expired.
		days := daysBetween(now, notAfter)
		if now.After(notAfter) {
			after = ValidityNote{Text: "EXPIRED (" + FormatDays(-days) + " ago)", Invalid: true}
		} else if days <= expiringSoonDays {
			after = ValidityNote{Text: "expires in " + FormatDays(days)}
		}
	}
	return before, after
}

// Validity returns the notes for the summary's dates.
func (s *CertSummary) Validity(now time.Time) (before, after ValidityNote) {
	return CheckValidity(parseOpenSSLDate(s.NotBefore), parseOpenSSLDate(s.NotAfter), now)
}

// FormatDays describes a whole number of days in words.
func FormatDays(days int) string {
	switch days {
	case 0:
		return "less than a day"
	case 1:
		return "1 day"
	default:
		return fmt.Sprintf("%d days", days)
	}
}

func daysBetween(from, to time.Time) int {
	return int(to.Sub(from).Hours() / 24)
}

// parseOpenSSLDate parses a date such as "Feb  5 15:53:38 2026 GMT", returning
// the zero time if it cannot.
func parseOpenSSLDate(s string) time.Time {
	t, err := time.Parse("Jan _2 15:04:05 2006 MST", s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// formatOpenSSLDate writes a date the way openssl x509 -dates does.
func formatOpenSSLDate(t time.Time) string {
	return t.UTC().Format("Jan _2 15:04:05 2006 GMT")
}
