package tui

import (
	"strings"
	"testing"

	"github.com/nickromney/certconv/internal/cert"
)

func TestInfoPane_FlagsExpiredOnDisplayButNotInCopy(t *testing.T) {
	ip := newInfoPane()
	ip.SetSummary(&cert.CertSummary{
		FileType:  cert.FileTypeCert,
		NotBefore: "Feb  5 15:53:38 2019 GMT",
		NotAfter:  "Feb  5 15:53:38 2020 GMT",
	})

	for _, line := range strings.Split(ip.renderSummary(), "\n") {
		if flagged := strings.Contains(line, "EXPIRED"); flagged != strings.Contains(line, "Not After") {
			t.Errorf("EXPIRED should appear on the Not After row only: %q", line)
		}
	}
	if strings.Contains(ip.CopyText(), "EXPIRED") {
		t.Errorf("copied summary should hold the dates only: %q", ip.CopyText())
	}
}

func TestThemes_AllDefineWarning(t *testing.T) {
	for _, name := range ThemeNames() {
		if ThemeByName(name).Warning == "" {
			t.Errorf("theme %q has no Warning colour", name)
		}
	}
}
