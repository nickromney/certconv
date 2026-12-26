package tui

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nickromney/certconv/internal/cert"
	"github.com/nickromney/certconv/internal/config"
	"github.com/nickromney/certconv/test/testutil"
)

// The info pane shows what certconv show prints, and still takes a .der file
// at its word when nothing in it can be read.
func TestLoadCertSummary_DescribesFilesByContentAndTrustsDER(t *testing.T) {
	pair := testutil.MakeCertPair(t)
	der, err := os.ReadFile(testutil.MakeDERCert(t, pair.CertPath))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	m := New(cert.NewDefaultEngine(), config.Default(), dir)

	for _, tc := range []struct {
		name    string
		data    []byte
		want    cert.FileType
		wantErr bool
	}{
		{"server.der", der, cert.FileTypeDER, false},
		{"server.crt", der, cert.FileTypeDER, false},
		{"junk.der", []byte("this is not a certificate!"), cert.FileTypeDER, true},
	} {
		path := filepath.Join(dir, tc.name)
		if err := os.WriteFile(path, tc.data, 0o600); err != nil {
			t.Fatal(err)
		}
		msg := m.loadCertSummary(path)().(CertSummaryMsg)
		if msg.Summary == nil || msg.Summary.FileType != tc.want || (msg.Err != nil) != tc.wantErr {
			t.Errorf("%s: got %+v, %v", tc.name, msg.Summary, msg.Err)
			continue
		}
		if !tc.wantErr && msg.Summary.Subject == "" {
			t.Errorf("%s: no subject", tc.name)
		}
	}
}
