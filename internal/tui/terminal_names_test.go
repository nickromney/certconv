package tui

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/nickromney/certconv/internal/cert"
	"github.com/nickromney/certconv/internal/config"
	"github.com/nickromney/certconv/test/testutil"
)

// Whoever makes a file or directory also chooses its name. No screen that shows
// one may pass its control characters on.
func TestFileAndDirectoryNamesCannotSendControlSequencesToTheTerminal(t *testing.T) {
	const hostile = "\x1b]0;PWNED\x07\x1b[2J\u009b31m\u202e\r\n\tx"
	dir := filepath.Join(t.TempDir(), "dir"+hostile)
	if err := os.MkdirAll(filepath.Join(dir, "sub"+hostile), 0o755); err != nil {
		t.Skipf("this filesystem refuses such a name: %v", err)
	}
	pair := testutil.MakeCertPair(t)
	certPEM, err := os.ReadFile(pair.CertPath)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "a"+hostile+".pem")
	for _, p := range []string{path, filepath.Join(dir, "sub"+hostile, "b"+hostile+".crt")} {
		if err := os.WriteFile(p, certPEM, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	selected := func() Model {
		m := New(cert.NewDefaultEngine(), config.Default(), dir)
		m.width, m.height = 220, 50
		m.eagerViews, m.autoMatchKey = false, false
		next, _ := m.updateFileSelected(FileSelectedMsg{Path: path})
		m = next.(Model)
		s, err := m.engine.Summary(m.ctx(), path, "")
		if err != nil {
			t.Fatal(err)
		}
		next, _ = m.updateCertSummary(CertSummaryMsg{Path: path, Selection: m.selection, Summary: s})
		return next.(Model)
	}
	openPicker := func(m Model) Model {
		next, _ := m.openFZFPicker()
		return next.(Model)
	}

	for label, tc := range map[string]struct {
		screen func(Model) Model
		shows  string // proves the name is on the screen at all
	}{
		"file list and titles": {func(m Model) Model { return m }, "PWNED"},
		"zoomed content title": {func(m Model) Model { m.zoomContent = true; return m }, "PWNED"},
		"picker":               {openPicker, "PWNED"},
		"picker with a query": {func(m Model) Model {
			m = openPicker(m)
			m.fzfPanel.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(hostile)}, 10)
			return m
		}, "Query: "},
		"picker error": {func(m Model) Model {
			m = openPicker(m)
			m.fzfPanel.errText = "open " + path + ": permission denied"
			return m
		}, "Error: "},
		"output command": {func(m Model) Model {
			next, _ := m.showOpenSSLCommand()
			return next.(Model)
		}, "Output Command"},
		"output command unavailable": {func(m Model) Model {
			m.toastText, m.toastSticky = "Output command unavailable:\nopen "+path, true
			return m
		}, "unavailable"},
		"status bar": {func(m Model) Model {
			next, _ := m.Update(StatusMsg{Text: "open " + path + ": no such file", IsErr: true})
			return next.(Model)
		}, "PWNED"},
		"failed check": {func(m Model) Model {
			next, _ := m.Update(ActionResultMsg{Path: m.selectedFile, Selection: m.selection, Message: "read " + path, Details: "read " + path, IsErr: true})
			m = next.(Model)
			m.contentPane.SetMode(contentPaneModeDetails)
			return m
		}, "PWNED"},
		"matched key": {func(m Model) Model {
			m.updateAutoKeyMatch(AutoKeyMatchMsg{CertPath: path, Selection: m.selection, KeyPath: filepath.Join(dir, "k"+hostile+".key")})
			return m
		}, "(matches)"},
		"unreadable file": {func(m Model) Model {
			m.infoPane.SetError("open " + path)
			m.contentPane.finish(viewLoadedMsg{view: contentPaneModeContent, load: m.contentPane.loads, err: errors.New("open " + path)})
			return m
		}, "PWNED"},
		"typed path": {func(m Model) Model {
			m.input.beginWithValue("text", "CA bundle path: ", path, "verify")
			m.input.note = hostile
			return m
		}, "CA bundle path"},
	} {
		t.Run(label, func(t *testing.T) {
			view := tc.screen(selected()).View()
			if got := controlsIn(view); len(got) != 0 {
				t.Errorf("control characters %q reach the terminal", got)
			}
			if strings.ContainsFunc(view, func(r rune) bool { return unicode.Is(unicode.Bidi_Control, r) }) {
				t.Error("a name can reorder the text around it")
			}
			if !strings.Contains(view, tc.shows) {
				t.Errorf("%q is not on the screen:\n%s", tc.shows, view)
			}
			if h := lipgloss.Height(view); h != 50 {
				t.Errorf("the screen is %d lines high, want 50", h)
			}
		})
	}
}
