package tui

import (
	"strings"

	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/nickromney/certconv/internal/cert"
	"github.com/nickromney/certconv/internal/safetext"
)

type contentPaneMode int

// In cycling order. contentViews has a row for each.
const (
	contentPaneModeContent contentPaneMode = iota
	contentPaneModeDetails
	contentPaneModeDetailsNoBag
	contentPaneModeParsed
	contentPaneModeModulus
	contentPaneModeOneLine
	contentPaneModeBase64
	contentPaneModeDERBase64
	contentPaneModePFXBase64
	contentPaneModeCount // sentinel for wrapping
)

func (m contentPaneMode) Next() contentPaneMode {
	return (m + 1) % contentPaneModeCount
}

func (m contentPaneMode) Prev() contentPaneMode {
	return (m - 1 + contentPaneModeCount) % contentPaneModeCount
}

func (m contentPaneMode) Title() string {
	if m < 0 || m >= contentPaneModeCount {
		return "?"
	}
	return contentViews[m].title
}

// contentPane is the bottom-right pane. It cycles between raw content,
// certificate details (with chain when possible), and alternative encodings.
type contentPane struct {
	viewport viewport.Model
	width    int
	height   int

	mode      contentPaneMode
	fileName  string
	views     [contentPaneModeCount]viewState
	loads     int // loads started so far
	wrapWidth int

	// Last action output is shown in Details mode.
	lastActionText  string
	lastActionIsErr bool
}

func newContentPane(oneLineWrapWidth int) contentPane {
	vp := viewport.New(0, 0)
	vp.SetContent("Select a file to view its content")
	if oneLineWrapWidth <= 0 {
		oneLineWrapWidth = 64
	}
	cp := contentPane{viewport: vp, fileName: "Content", wrapWidth: oneLineWrapWidth}
	cp.views[contentPaneModeContent] = viewState{status: viewReady, body: viewBody{text: "Select a file to view its content"}}
	return cp
}

func (cp *contentPane) BorderTitle() string {
	return cp.titleText()
}

func (cp *contentPane) SetSize(w, h int) {
	cp.width = w
	cp.height = h
	if w < 0 {
		w = 0
	}
	if h < 0 {
		h = 0
	}
	cp.viewport.Width = w
	cp.viewport.Height = h
}

func (cp *contentPane) Mode() contentPaneMode {
	return cp.mode
}

func (cp *contentPane) SetMode(mode contentPaneMode) {
	if cp.mode == mode {
		return
	}
	cp.mode = mode
	cp.refreshViewport(true)
}

func (cp *contentPane) SetLastAction(text string, isErr bool) {
	cp.lastActionText = text
	cp.lastActionIsErr = isErr
	if contentViews[cp.mode].lastAction {
		cp.refreshViewport(false)
	}
}

func (cp *contentPane) Update(msg tea.Msg) tea.Cmd {
	return updateScroll(&cp.viewport, msg)
}

func (cp *contentPane) View(focused bool) string {
	_ = focused // borders/labels are handled by the grid renderer.
	view := cp.viewport.View()
	// Apply paneTextColor to lines that don't already carry ANSI styling.
	// This gives high-contrast themes correct colouring on plain-text lines
	// (PEM, base64, openssl output) while preserving intentional styling on
	// lines that use lipgloss (dim notes, error messages).
	lines := strings.Split(view, "\n")
	for i, line := range lines {
		if !strings.Contains(line, "\x1b[") {
			lines[i] = lipgloss.NewStyle().Foreground(paneTextColor).Render(line)
		}
	}
	view = strings.Join(lines, "\n")
	return lipgloss.NewStyle().Width(cp.width).Height(cp.height).Render(view)
}

// visible gives the state behind the current view, and its text.
func (cp *contentPane) visible() (viewState, string) {
	st := cp.views[cp.mode.loadedBy()]
	if derive := contentViews[cp.mode].derive; derive != nil {
		return st, derive(st.body.text)
	}
	return st, st.body.text
}

func (cp *contentPane) CanCopy() bool {
	st, _ := cp.visible()
	return st.status != viewLoading && strings.TrimSpace(cp.CopyText()) != ""
}

// CopyText gives the view's text, whole even if it is cut short on screen, or
// its error.
func (cp *contentPane) CopyText() string {
	st, text := cp.visible()
	switch {
	case st.status == viewFailed:
		text = st.err.Error()
	case st.body.whole != "":
		text = st.body.whole
	}
	if contentViews[cp.mode].lastAction {
		return cp.detailsCopyText(text)
	}
	return text
}

func (cp *contentPane) detailsCopyText(details string) string {
	details = strings.TrimRight(details, "\n")
	last := strings.TrimSpace(cp.lastActionText)
	if last == "" {
		return details
	}
	if details == "" {
		return "Last action:\n" + cp.lastActionText
	}
	return details + "\n\nLast action:\n" + cp.lastActionText
}

// CopyLabel describes what CopyText gives, for the message shown after a copy.
func (cp *contentPane) CopyLabel() string {
	label := contentViews[cp.mode].copyLabel
	if st, _ := cp.visible(); st.status == viewFailed {
		return label + " error"
	}
	return label
}

func (cp *contentPane) titleText() string {
	if cp.fileName != "" {
		return cp.mode.Title() + " [" + safetext.Line(cp.fileName) + "]"
	}
	return cp.mode.Title()
}

func (cp *contentPane) refreshViewport(resetScroll bool) {
	cp.viewport.SetContent(cp.viewText())
	if resetScroll {
		cp.viewport.GotoTop()
	}
}

// viewText renders the current mode for display. The text and errors come from
// an untrusted file, so each goes through safetext before it is styled.
func (cp *contentPane) viewText() string {
	dim := lipgloss.NewStyle().Foreground(paneDimColor)
	st, text := cp.visible()
	switch {
	case st.status == viewLoading:
		return dim.Render("Loading...")
	case st.status == viewMissing:
		return dim.Render("Not generated. Cycle views to generate.")
	case st.status == viewFailed && cert.IsPFXIncorrectPassword(st.err):
		text = errorStyle.Render("PFX password required (cycle to Details in pane 3 to enter password).")
	case st.status == viewFailed:
		text = errorStyle.Render(safetext.Block(st.err.Error()))
	case st.body.note != "":
		text = wrapFixed(safetext.Block(text), cp.wrapWidth) + "\n\n" + dim.Render(st.body.note)
	default:
		text = safetext.Block(text)
	}
	if contentViews[cp.mode].lastAction {
		return cp.withLastAction(text)
	}
	return text
}

func (cp *contentPane) withLastAction(text string) string {
	if strings.TrimSpace(cp.lastActionText) == "" {
		return text
	}
	sep := "\n\n" + lipgloss.NewStyle().Foreground(paneDimColor).Render("Last action:") + "\n"
	lastAction := safetext.Block(cp.lastActionText)
	if cp.lastActionIsErr {
		return text + sep + errorStyle.Render(lastAction)
	}
	return text + sep + lastAction
}

// wrapFixed starts a new line after every width characters.
func wrapFixed(s string, width int) string {
	if width <= 0 {
		return s
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == width {
			b.WriteByte('\n')
			n = 0
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
