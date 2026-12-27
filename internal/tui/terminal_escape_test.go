package tui

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/nickromney/certconv/internal/cert"
)

// styling is what lipgloss itself writes: SGR sequences and nothing else.
var styling = regexp.MustCompile("\x1b\\[[0-9;]*m")

// controlsIn lists the characters in a rendered view, other than the
// application's own styling, that a terminal would act on.
func controlsIn(view string) []string {
	var found []string
	for _, r := range styling.ReplaceAllString(view, "") {
		if r != '\n' && (r < 0x20 || (r >= 0x7f && r <= 0x9f)) {
			found = append(found, string(r))
		}
	}
	return found
}

// A viewed file is untrusted. Nothing in it may reach the terminal as a
// control sequence, in any view that shows its text.
func TestViewedFileCannotSendControlSequencesToTheTerminal(t *testing.T) {
	const hostile = "before\x1b]0;PWNED\x07 \x1b[31mred\x1b[2J \u009b31m \r over \x7f after"

	shows := map[string]func(cp *contentPane){
		"details, no bag": func(cp *contentPane) {
			cp.SetMode(contentPaneModeDetailsNoBag)
			cp.seed(contentPaneModeDetails, hostile)
		},
		"last action": func(cp *contentPane) {
			cp.SetMode(contentPaneModeDetails)
			cp.seed(contentPaneModeDetails, "details")
			cp.SetLastAction(hostile, false)
		},
		"last action error": func(cp *contentPane) {
			cp.SetMode(contentPaneModeDetails)
			cp.seed(contentPaneModeDetails, "details")
			cp.SetLastAction(hostile, true)
		},
		"one line, wrapped": func(cp *contentPane) {
			cp.SetMode(contentPaneModeOneLine)
			cp.seed(contentPaneModeOneLine, hostile)
			cp.views[contentPaneModeOneLine].body.note = "wrapped"
			cp.refreshViewport(true)
		},
	}
	for mode := range contentPaneModeCount {
		if mode.loadedBy() != mode {
			continue
		}
		shows[mode.Title()] = func(cp *contentPane) { cp.SetMode(mode); cp.seed(mode, hostile) }
		shows[mode.Title()+" error"] = func(cp *contentPane) {
			cp.SetMode(mode)
			_ = cp.start(mode, viewInputs{})
			cp.finish(viewLoadedMsg{view: mode, load: cp.loads, err: errors.New(hostile)})
		}
	}
	for label, show := range shows {
		t.Run(label, func(t *testing.T) {
			cp := newContentPane(64)
			cp.SetSize(200, 20)
			show(&cp)
			view := cp.View(true)
			if got := controlsIn(view); len(got) != 0 {
				t.Errorf("control characters %q reach the terminal:\n%q", got, view)
			}
			if strings.Contains(view, "\x1b[31mred") {
				t.Errorf("the file chose its own colour:\n%q", view)
			}
			if !strings.Contains(view, "PWNED") || !strings.Contains(view, "after") {
				t.Errorf("the harmless text is gone:\n%q", view)
			}
		})
	}

	t.Run("summary pane", func(t *testing.T) {
		ip := newInfoPane()
		ip.SetSize(200, 20)
		ip.SetSummaryWithInlineError(&cert.CertSummary{FileType: cert.FileTypePublicKey, PublicKeyComment: hostile}, hostile)
		if got := controlsIn(ip.View(true)); len(got) != 0 {
			t.Errorf("control characters %q reach the terminal", got)
		}
		ip.SetError(hostile)
		if got := controlsIn(ip.View(true)); len(got) != 0 {
			t.Errorf("error: control characters %q reach the terminal", got)
		}
	})

	t.Run("read from disk", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "x.pem")
		// A bare 0x9b byte is not valid UTF-8, but some terminals act on it.
		if err := os.WriteFile(path, []byte(hostile+"\x9b2J"), 0o600); err != nil {
			t.Fatal(err)
		}
		body, err := loadRawView(viewInputs{path: path})
		if err != nil {
			t.Fatal(err)
		}
		cp := newContentPane(64)
		cp.SetSize(200, 20)
		cp.seed(contentPaneModeContent, body.text)
		view := cp.View(true)
		if got := controlsIn(view); len(got) != 0 || strings.Contains(view, "\x9b2J") {
			t.Errorf("control characters %q reach the terminal:\n%q", got, view)
		}
		if cp.CopyText() != hostile+"\x9b2J" {
			t.Errorf("copy no longer returns the file's exact text: %q", cp.CopyText())
		}
	})

	t.Run("ordinary text is shown as it is", func(t *testing.T) {
		cp := newContentPane(64)
		cp.SetSize(80, 5)
		cp.seed(contentPaneModeContent, "CN=Zoë\r\n\tindented\r\n")
		view := cp.View(true)
		if !strings.Contains(view, "CN=Zoë") || !strings.Contains(view, "    indented") || strings.Contains(view, "\ufffd") {
			t.Errorf("got %q", view)
		}
	})
}
