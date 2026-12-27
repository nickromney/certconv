package tui

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nickromney/certconv/internal/cert"
)

func TestContentPaneMode_CycleWraps(t *testing.T) {
	mode := contentPaneModeContent
	for range int(contentPaneModeCount) {
		mode = mode.Next()
	}
	if mode != contentPaneModeContent {
		t.Fatalf("expected Next to wrap back to content, got %v", mode)
	}

	mode = contentPaneModeContent
	mode = mode.Prev()
	if mode != contentPaneModeCount-1 {
		t.Fatalf("expected Prev from content to wrap to last mode, got %v", mode)
	}
}

func TestContentPane_DetailsNoBagStrips(t *testing.T) {
	cp := newContentPane(64)
	cp.seed(contentPaneModeDetails, "Bag Attributes\nfriendlyName: x\n-----BEGIN CERTIFICATE-----\nAAA\n")
	cp.SetMode(contentPaneModeDetailsNoBag)

	got := cp.CopyText()
	if strings.Contains(got, "Bag Attributes") || strings.Contains(got, "friendlyName") {
		t.Fatalf("expected bag attributes stripped, got:\n%s", got)
	}
	if !strings.Contains(got, "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("expected PEM preserved, got:\n%s", got)
	}
}

func TestContentPane_CopyIncludesLastAction(t *testing.T) {
	cp := newContentPane(64)
	cp.seed(contentPaneModeDetails, "details-here")
	cp.SetLastAction("action-output", false)
	cp.SetMode(contentPaneModeDetails)

	got := cp.CopyText()
	if !strings.Contains(got, "details-here") || !strings.Contains(got, "Last action:") || !strings.Contains(got, "action-output") {
		t.Fatalf("expected details + last action, got:\n%s", got)
	}
}

func TestContentPane_CanCopyRespectsModeAndLoading(t *testing.T) {
	cp := newContentPane(64)
	cp.seed(contentPaneModeContent, "hello")
	cp.SetMode(contentPaneModeContent)
	if !cp.CanCopy() {
		t.Fatalf("expected CanCopy in content mode")
	}

	cp.SetMode(contentPaneModeBase64)
	if cp.CanCopy() {
		t.Fatalf("expected CanCopy false when base64 not generated")
	}
	cp.seed(contentPaneModeBase64, "abc")
	if !cp.CanCopy() {
		t.Fatalf("expected CanCopy true when base64 present")
	}

	_ = cp.start(contentPaneModeBase64, viewInputs{})
	if cp.CanCopy() {
		t.Fatalf("expected CanCopy false while loading")
	}
}

func TestContentPane_OneLineAlreadySingleLine_WrapsDisplayButCopyStaysOneLine(t *testing.T) {
	cp := newContentPane(64)
	cp.SetSize(80, 10)
	cp.SetMode(contentPaneModeOneLine)
	cp.seed(contentPaneModeOneLine, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz")
	cp.views[contentPaneModeOneLine].body.note = "wrapped"
	cp.refreshViewport(true)

	// Display should be wrapped.
	v := cp.View(true)
	if !strings.Contains(v, "\n") {
		t.Fatalf("expected wrapped display to include newlines")
	}

	// Copy text should remain a single line.
	c := cp.CopyText()
	if strings.Contains(c, "\n") {
		t.Fatalf("expected CopyText to be single-line")
	}
}

// seed puts text in a view as if it had been loaded.
func (cp *contentPane) seed(mode contentPaneMode, text string) {
	cp.views[mode] = viewState{status: viewReady, body: viewBody{text: text}}
	cp.refreshViewport(true)
}

// A view can stop being offered while it is on screen. The next one is then
// its neighbour in the cycle, not the second view.
func TestCycle_FromAViewNoLongerOffered(t *testing.T) {
	in := viewInputs{fileType: cert.FileTypeCert}
	for _, tc := range []struct {
		from contentPaneMode
		next bool
		want contentPaneMode
	}{
		{contentPaneModeDetailsNoBag, true, contentPaneModeParsed},
		{contentPaneModeDetailsNoBag, false, contentPaneModeDetails},
		{contentPaneModePFXBase64, true, contentPaneModeContent},
		{contentPaneModePFXBase64, false, contentPaneModeDERBase64},
		// Offered views step as they always have.
		{contentPaneModeContent, false, contentPaneModeDERBase64},
		{contentPaneModeDetails, true, contentPaneModeParsed},
	} {
		cp := newContentPane(0)
		cp.SetMode(tc.from)
		cp.cycle(tc.next, in)
		if cp.Mode() != tc.want {
			t.Errorf("from %q, next %v: got %q, want %q", tc.from.Title(), tc.next, cp.Mode().Title(), tc.want.Title())
		}
	}
}

// An error on screen can be copied, in every view, and the message says that an
// error is what was copied.
func TestCopy_AFailedViewGivesItsError(t *testing.T) {
	for mode := range contentPaneModeCount {
		if contentViews[mode].derive != nil {
			continue // not offered unless its source loaded
		}
		cp := newContentPane(0)
		cp.SetMode(mode)
		cp.views[mode] = viewState{status: viewFailed, err: errors.New("openssl said no")}
		if !cp.CanCopy() || cp.CopyText() != "openssl said no" || cp.CopyLabel() != contentViews[mode].copyLabel+" error" {
			t.Errorf("%s: can copy %v, %q as %q", mode.Title(), cp.CanCopy(), cp.CopyText(), cp.CopyLabel())
		}
		cp.views[mode] = viewState{status: viewReady, body: viewBody{text: "text"}}
		if cp.CopyText() != "text" || cp.CopyLabel() != contentViews[mode].copyLabel {
			t.Errorf("%s: %q as %q", mode.Title(), cp.CopyText(), cp.CopyLabel())
		}
		cp.views[mode] = viewState{status: viewLoading}
		if cp.CanCopy() {
			t.Errorf("%s: can copy while loading", mode.Title())
		}
	}
}

// A long file is cut short on screen. Its copy is not.
func TestCopy_ALongFileIsCopiedWhole(t *testing.T) {
	data := strings.Repeat("0123456789abcdef\n", 1000)
	path := filepath.Join(t.TempDir(), "bundle.pem")
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	body, err := loadRawView(viewInputs{path: path})
	if err != nil {
		t.Fatal(err)
	}
	cp := newContentPane(0)
	cp.views[contentPaneModeContent] = viewState{status: viewReady, body: body}
	if !strings.Contains(cp.viewText(), "truncated, 17000 bytes total") {
		t.Error("the screen does not say the file is cut short")
	}
	if cp.CopyText() != data {
		t.Errorf("copied %d bytes of %d", len(cp.CopyText()), len(data))
	}
}
