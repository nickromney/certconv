package tui

import (
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type contentPaneMode int

const (
	contentPaneModeContent contentPaneMode = iota
	contentPaneModeDetails
	contentPaneModeDetailsNoBag
	contentPaneModeModulus
	contentPaneModeOneLine
	contentPaneModeBase64
	contentPaneModeDERBase64
	contentPaneModePFXBase64
	contentPaneModeParsed
	contentPaneModeCount // sentinel for wrapping
)

func (m contentPaneMode) Next() contentPaneMode {
	return (m + 1) % contentPaneModeCount
}

func (m contentPaneMode) Prev() contentPaneMode {
	return (m - 1 + contentPaneModeCount) % contentPaneModeCount
}

func (m contentPaneMode) Title() string {
	switch m {
	case contentPaneModeContent:
		return "Content"
	case contentPaneModeDetails:
		return "Details"
	case contentPaneModeDetailsNoBag:
		return "Details (No Bag Attributes)"
	case contentPaneModeModulus:
		return "RSA Modulus"
	case contentPaneModeOneLine:
		return "Content (One Line)"
	case contentPaneModeBase64:
		return "Content (Base64)"
	case contentPaneModeDERBase64:
		return "DER (Base64)"
	case contentPaneModePFXBase64:
		return "PFX (Base64)"
	case contentPaneModeParsed:
		return "Parsed Certificate"
	default:
		return "?"
	}
}

// contentPane is the bottom-right pane. It cycles between raw content,
// certificate details (with chain when possible), and alternative encodings.
type contentPane struct {
	viewport viewport.Model
	width    int
	height   int

	mode contentPaneMode

	// Content view
	contentTitle string
	contentText  string

	// Details view
	detailsText      string
	detailsNoBagText string

	// Alternative encodings
	modulusText              string
	modulusErr               string
	oneLineText              string
	oneLineAlreadySingleLine bool
	oneLineWrapWidth         int
	base64Text               string
	derBase64Text            string
	pfxBase64Text            string
	parsedText               string
	parsedErr                string
	oneLineErr               string
	base64Err                string
	derBase64Err             string
	pfxBase64Err             string

	// Last action output is shown in Details mode.
	lastActionText  string
	lastActionIsErr bool

	loading bool
}

func newContentPane(oneLineWrapWidth int) contentPane {
	vp := viewport.New(0, 0)
	vp.SetContent("Select a file to view its content")
	if oneLineWrapWidth <= 0 {
		oneLineWrapWidth = 64
	}
	return contentPane{
		viewport:         vp,
		mode:             contentPaneModeContent,
		contentTitle:     "Content",
		contentText:      "Select a file to view its content",
		detailsText:      "",
		oneLineText:      "",
		base64Text:       "",
		oneLineWrapWidth: oneLineWrapWidth,
		loading:          false,
	}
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

func (cp *contentPane) ResetForFile() {
	cp.detailsText = ""
	cp.detailsNoBagText = ""
	cp.modulusText = ""
	cp.modulusErr = ""
	cp.parsedText = ""
	cp.parsedErr = ""
	cp.oneLineText = ""
	cp.base64Text = ""
	cp.derBase64Text = ""
	cp.pfxBase64Text = ""
	cp.oneLineErr = ""
	cp.base64Err = ""
	cp.derBase64Err = ""
	cp.pfxBase64Err = ""
	cp.lastActionText = ""
	cp.lastActionIsErr = false
}

func (cp *contentPane) HasDetails() bool {
	return strings.TrimSpace(cp.detailsText) != ""
}

func (cp *contentPane) HasModulus() bool {
	return hasDerived(cp.modulusText, cp.modulusErr)
}

func (cp *contentPane) HasOneLine() bool {
	return hasDerived(cp.oneLineText, cp.oneLineErr)
}

func (cp *contentPane) HasBase64() bool {
	return hasDerived(cp.base64Text, cp.base64Err)
}

func (cp *contentPane) HasDERBase64() bool {
	return hasDerived(cp.derBase64Text, cp.derBase64Err)
}

func (cp *contentPane) HasPFXBase64() bool {
	return hasDerived(cp.pfxBase64Text, cp.pfxBase64Err)
}

func (cp *contentPane) SetContent(title, content string) {
	cp.contentTitle = title
	cp.contentText = content
	cp.loading = false
	if cp.mode == contentPaneModeContent {
		cp.refreshViewport(true)
	}
}

func (cp *contentPane) SetDetails(text string) {
	cp.detailsText = text
	cp.detailsNoBagText = stripBagAttributes(text)
	cp.loading = false
	if cp.mode == contentPaneModeDetails || cp.mode == contentPaneModeDetailsNoBag {
		cp.refreshViewport(true)
	}
}

// hasDerived reports whether an on-demand view has been generated, or failed.
func hasDerived(text, errText string) bool {
	return strings.TrimSpace(text) != "" || strings.TrimSpace(errText) != ""
}

// setDerived stores the outcome of an on-demand view and redraws it if visible.
func (cp *contentPane) setDerived(mode contentPaneMode, textField, errField *string, text, errText string) {
	*textField = text
	*errField = errText
	cp.loading = false
	if cp.mode == mode {
		cp.refreshViewport(true)
	}
}

func (cp *contentPane) SetModulus(text string) {
	cp.setDerived(contentPaneModeModulus, &cp.modulusText, &cp.modulusErr, text, "")
}

func (cp *contentPane) HasParsed() bool {
	return hasDerived(cp.parsedText, cp.parsedErr)
}

func (cp *contentPane) SetParsed(text string) {
	cp.setDerived(contentPaneModeParsed, &cp.parsedText, &cp.parsedErr, text, "")
}

func (cp *contentPane) SetParsedError(err string) {
	cp.setDerived(contentPaneModeParsed, &cp.parsedText, &cp.parsedErr, "", err)
}

func (cp *contentPane) SetModulusError(err string) {
	cp.setDerived(contentPaneModeModulus, &cp.modulusText, &cp.modulusErr, "", err)
}

func (cp *contentPane) SetOneLine(text string) {
	cp.SetOneLineWithMeta(text, false)
}

func (cp *contentPane) SetOneLineWithMeta(text string, alreadySingleLine bool) {
	cp.oneLineAlreadySingleLine = alreadySingleLine
	cp.setDerived(contentPaneModeOneLine, &cp.oneLineText, &cp.oneLineErr, text, "")
}

func (cp *contentPane) SetOneLineError(err string) {
	cp.oneLineAlreadySingleLine = false
	cp.setDerived(contentPaneModeOneLine, &cp.oneLineText, &cp.oneLineErr, "", err)
}

func (cp *contentPane) SetBase64(text string) {
	cp.setDerived(contentPaneModeBase64, &cp.base64Text, &cp.base64Err, text, "")
}

func (cp *contentPane) SetBase64Error(err string) {
	cp.setDerived(contentPaneModeBase64, &cp.base64Text, &cp.base64Err, "", err)
}

func (cp *contentPane) SetDERBase64(text string) {
	cp.setDerived(contentPaneModeDERBase64, &cp.derBase64Text, &cp.derBase64Err, text, "")
}

func (cp *contentPane) SetDERBase64Error(err string) {
	cp.setDerived(contentPaneModeDERBase64, &cp.derBase64Text, &cp.derBase64Err, "", err)
}

func (cp *contentPane) SetPFXBase64(text string) {
	cp.setDerived(contentPaneModePFXBase64, &cp.pfxBase64Text, &cp.pfxBase64Err, text, "")
}

func (cp *contentPane) SetPFXBase64Error(err string) {
	cp.setDerived(contentPaneModePFXBase64, &cp.pfxBase64Text, &cp.pfxBase64Err, "", err)
}

func (cp *contentPane) SetLastAction(text string, isErr bool) {
	cp.lastActionText = text
	cp.lastActionIsErr = isErr
	if cp.mode == contentPaneModeDetails || cp.mode == contentPaneModeDetailsNoBag {
		cp.refreshViewport(false)
	}
}

func (cp *contentPane) SetLoading() {
	cp.loading = true
	cp.refreshViewport(false)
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

func (cp *contentPane) HasBagAttributes() bool {
	if strings.TrimSpace(cp.detailsText) == "" {
		return false
	}
	// Only expose the "no bag" view when it actually changes output.
	if !strings.Contains(cp.detailsText, "Bag Attributes") {
		return false
	}
	return cp.detailsNoBagText != cp.detailsText
}

func (cp *contentPane) CanCopy() bool {
	if cp.loading {
		return false
	}

	switch cp.mode {
	case contentPaneModeContent:
		return strings.TrimSpace(cp.contentText) != ""
	case contentPaneModeDetails:
		return strings.TrimSpace(cp.detailsText) != "" || strings.TrimSpace(cp.lastActionText) != ""
	case contentPaneModeDetailsNoBag:
		return strings.TrimSpace(cp.detailsNoBagText) != "" || strings.TrimSpace(cp.lastActionText) != ""
	case contentPaneModeModulus:
		return strings.TrimSpace(cp.modulusText) != ""
	case contentPaneModeParsed:
		return strings.TrimSpace(cp.parsedText) != ""
	case contentPaneModeOneLine:
		return strings.TrimSpace(cp.oneLineText) != ""
	case contentPaneModeBase64:
		return strings.TrimSpace(cp.base64Text) != ""
	case contentPaneModeDERBase64:
		return strings.TrimSpace(cp.derBase64Text) != ""
	case contentPaneModePFXBase64:
		return strings.TrimSpace(cp.pfxBase64Text) != ""
	default:
		return false
	}
}

func (cp *contentPane) CopyText() string {
	switch cp.mode {
	case contentPaneModeContent:
		return cp.contentText
	case contentPaneModeDetails:
		return cp.detailsCopyText(cp.detailsText)
	case contentPaneModeDetailsNoBag:
		return cp.detailsCopyText(cp.detailsNoBagText)
	case contentPaneModeModulus:
		return cp.modulusText
	case contentPaneModeParsed:
		return cp.parsedText
	case contentPaneModeOneLine:
		return cp.oneLineText
	case contentPaneModeBase64:
		return cp.base64Text
	case contentPaneModeDERBase64:
		return cp.derBase64Text
	case contentPaneModePFXBase64:
		return cp.pfxBase64Text
	default:
		return ""
	}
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

// CopyLabel returns a human-readable description for toast messages
// when the current view is copied to the clipboard.
func (m contentPaneMode) CopyLabel() string {
	switch m {
	case contentPaneModeContent:
		return "File content"
	case contentPaneModeDetails:
		return "Details"
	case contentPaneModeDetailsNoBag:
		return "Details (no bag attributes)"
	case contentPaneModeModulus:
		return "RSA modulus"
	case contentPaneModeOneLine:
		return "One-line content"
	case contentPaneModeBase64:
		return "Base64"
	case contentPaneModeDERBase64:
		return "DER base64"
	case contentPaneModePFXBase64:
		return "PFX base64"
	case contentPaneModeParsed:
		return "Parsed certificate"
	default:
		return "Content"
	}
}

func (cp *contentPane) titleText() string {
	title := cp.mode.Title()
	if cp.contentTitle != "" {
		return title + " [" + cp.contentTitle + "]"
	}
	return title
}

func (cp *contentPane) refreshViewport(resetScroll bool) {
	if cp.loading {
		cp.viewport.SetContent(lipgloss.NewStyle().Foreground(paneDimColor).Render("Loading..."))
		if resetScroll {
			cp.viewport.GotoTop()
		}
		return
	}

	cp.viewport.SetContent(cp.viewText())
	if resetScroll {
		cp.viewport.GotoTop()
	}
}

// viewText renders the current mode for display.
func (cp *contentPane) viewText() string {
	switch cp.mode {
	case contentPaneModeContent:
		return displaySafe(cp.contentText)
	case contentPaneModeDetails:
		return cp.detailsViewText(cp.detailsText)
	case contentPaneModeDetailsNoBag:
		return cp.detailsViewText(cp.detailsNoBagText)
	case contentPaneModeModulus:
		return derivedView(cp.modulusText, cp.modulusErr, nil)
	case contentPaneModeParsed:
		return derivedView(cp.parsedText, cp.parsedErr, nil)
	case contentPaneModeOneLine:
		return derivedView(cp.oneLineText, cp.oneLineErr, cp.oneLineView)
	case contentPaneModeBase64:
		return derivedView(cp.base64Text, cp.base64Err, func(s string) string {
			return cp.wrappedBase64View(s, "Wrapped for display. Copy keeps a single line.")
		})
	case contentPaneModeDERBase64:
		return derivedView(cp.derBase64Text, cp.derBase64Err, func(s string) string {
			return cp.wrappedBase64View(s, "DER preview. Wrapped for display; copy keeps a single line.")
		})
	case contentPaneModePFXBase64:
		return derivedView(cp.pfxBase64Text, cp.pfxBase64Err, func(s string) string {
			return cp.wrappedBase64View(s, "PFX preview (export password: empty). Wrapped for display; copy keeps a single line.")
		})
	default:
		return ""
	}
}

// derivedView renders an on-demand view: its error, a placeholder until it has
// been generated, or its text through format (nil shows the text as is).
func derivedView(text, errText string, format func(string) string) string {
	switch {
	case strings.TrimSpace(errText) != "":
		return errorStyle.Render(displaySafe(errText))
	case strings.TrimSpace(text) == "":
		return lipgloss.NewStyle().Foreground(paneDimColor).Render("Not generated. Cycle views to generate.")
	case format == nil:
		return displaySafe(text)
	default:
		return format(text)
	}
}

func (cp *contentPane) oneLineView(text string) string {
	if !cp.oneLineAlreadySingleLine {
		return displaySafe(text)
	}
	// If the file is already one line, show a wrapped view for readability.
	// Copy still uses the exact single-line string.
	note := lipgloss.NewStyle().Foreground(paneDimColor).Render(
		"Already single-line; wrapped to " + strconv.Itoa(cp.oneLineWrapWidth) + " columns for display. Copy keeps the single line.",
	)
	return displaySafe(wrapFixed(text, cp.oneLineWrapWidth)) + "\n\n" + note
}

func (cp *contentPane) wrappedBase64View(s string, note string) string {
	w := cp.oneLineWrapWidth
	if w <= 0 {
		w = 64
	}
	wrapped := wrapFixed(s, w)
	if strings.TrimSpace(note) == "" {
		return wrapped
	}
	n := lipgloss.NewStyle().Foreground(paneDimColor).Render(note)
	return wrapped + "\n\n" + n
}

func (cp *contentPane) detailsViewText(details string) string {
	if strings.TrimSpace(details) == "" {
		return lipgloss.NewStyle().Foreground(paneDimColor).Render("No details loaded. Cycle views to load details.")
	}

	text := displaySafe(details)
	lastAction := displaySafe(cp.lastActionText)
	if strings.TrimSpace(cp.lastActionText) == "" {
		return text
	}

	sep := "\n\n" + lipgloss.NewStyle().Foreground(paneDimColor).Render("Last action:") + "\n"
	if cp.lastActionIsErr {
		return text + sep + errorStyle.Render(lastAction)
	}
	return text + sep + lastAction
}

func wrapFixed(s string, width int) string {
	if width <= 0 || s == "" {
		return s
	}

	// Note: this is for base64-ish content; we keep it byte-based for simplicity.
	var b strings.Builder
	for i := 0; i < len(s); i += width {
		end := i + width
		if end > len(s) {
			end = len(s)
		}
		b.WriteString(s[i:end])
		if end < len(s) {
			b.WriteByte('\n')
		}
	}
	return b.String()
}
