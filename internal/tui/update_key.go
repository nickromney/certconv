package tui

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/nickromney/certconv/internal/cert"
)

func (m Model) updateWindowSize(msg tea.WindowSizeMsg) (tea.Model, tea.Cmd) {
	m.width = msg.Width
	m.height = msg.Height
	m.layoutPanes()
	m.refreshHelp()
	return m, nil
}

// updateKey offers a key to each layer in turn, front to back. The first one
// that handles it ends the search. That settles what a key does if the user has
// bound one that is also built in.
func (m Model) updateKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if next, cmd, handled := m.updateOverlayKey(msg); handled {
		return next, cmd
	}

	key := msg.String()
	m.maybeClearQuitPrompt(key)
	m.maybeClearCopyStatus(key)

	if key == "ctrl+c" || (key == "q" && m.quitArmed) {
		return m, tea.Quit
	}
	if key == "q" {
		m.armQuitPrompt()
		return m, nil
	}
	if m.updateLayoutKey(key) {
		return m, nil
	}
	if next, cmd, handled := m.updateCommandKey(key); handled {
		return next, cmd
	}
	if next, ok := m.viewStep(key); ok {
		return m.cycleContentPane(next)
	}
	return m.updateFocusedPane(msg)
}

// updateOverlayKey handles a key for whatever is drawn over the panes: a toast,
// an input prompt, the file picker or the action panel. All but a toast that
// goes away by itself keep every key to themselves.
func (m *Model) updateOverlayKey(msg tea.KeyMsg) (tea.Model, tea.Cmd, bool) {
	key := msg.String()

	// Non-sticky toasts dismiss on any key. Sticky toasts require Esc.
	if m.toastText != "" {
		if !m.toastSticky {
			m.toastText = ""
		} else if key == "esc" || (key == "o" && strings.TrimSpace(m.opensslCommandText) != "") {
			m.dismissToast()
			return *m, nil, true
		}
	}

	switch {
	case m.input.active():
		next, cmd := m.handleInputKey(msg)
		return next, cmd, true
	case m.fzfPanel.visible:
		cmd := m.fzfPanel.Update(msg, m.fzfListHeight())
		return *m, cmd, true
	case !m.actionPanel.visible:
		return *m, nil, false
	}

	switch key {
	case "u":
		m.actionPanel.Hide()
		m.toggleHelp()
		return *m, nil, true
	case "o":
		m.actionPanel.Hide()
		next, cmd := m.showOpenSSLCommand()
		return next, cmd, true
	}
	cmd := m.actionPanel.Update(msg)
	return *m, cmd, true
}

// updateLayoutKey handles the keys that zoom, resize and focus panes.
func (m *Model) updateLayoutKey(key string) bool {
	if key != "z" {
		if file, summary := m.resizeStep(key); file != 0 || summary != 0 {
			m.resizePanes(file, summary)
			return true
		}
	}
	switch key {
	case "z":
		m.zoomContent = !m.zoomContent
		if m.zoomContent {
			m.focused = PaneContent
		}
		m.layoutPanes()
		m.refreshHelp()
	case "tab":
		m.focused = m.focused.Next()
	case "shift+tab":
		m.focused = m.focused.Prev()
	case "1":
		m.focused = PaneFiles
	case "2":
		m.focused = PaneInfo
	case "3":
		m.focused = PaneContent
	default:
		return false
	}
	return true
}

// resizeStep gives the change in the file pane's width and the summary pane's
// height, in percentage points, that key asks for.
func (m *Model) resizeStep(key string) (file, summary int) {
	switch key {
	case "ctrl+left":
		return -2, 0
	case "ctrl+right":
		return +2, 0
	case "ctrl+up":
		return 0, +2
	case "ctrl+down":
		return 0, -2
	case m.keyResizeFileLess:
		return -2, 0
	case m.keyResizeFileMore:
		return +2, 0
	case m.keyResizeSummaryMore:
		return 0, +2
	case m.keyResizeSummaryLess:
		return 0, -2
	}
	return 0, 0
}

func (m *Model) resizePanes(filePct, summaryPct int) {
	if filePct != 0 {
		m.filePanePct = clampInt(m.filePanePct+filePct, 5, 95, 28)
	}
	if summaryPct != 0 {
		m.summaryPanePct = clampInt(m.summaryPanePct+summaryPct, 5, 95, 38)
	}
	m.layoutPanes()
}

// updateCommandKey handles the keys that do something whichever pane has focus.
func (m *Model) updateCommandKey(key string) (tea.Model, tea.Cmd, bool) {
	var cmd tea.Cmd
	switch key {
	case m.keyCopy:
		cmd = m.copyFocused()
	case "a", "?":
		next, cmd := m.toggleReadOnlyActions()
		return next, cmd, true
	case "u":
		m.toggleHelp()
	case "o":
		next, cmd := m.showOpenSSLCommand()
		return next, cmd, true
	case "esc":
		if !m.quitArmed && !m.showHelp {
			return *m, nil, false
		}
		if m.quitArmed {
			m.disarmQuitPrompt()
		} else {
			m.showHelp = false
		}
	case "f", "@":
		next, cmd := m.openFZFPicker()
		return next, cmd, true
	case "v":
		m.toggleShowAllFiles()
	case "t":
		m.cycleTheme(true)
		m.refreshHelp()
		// Keep the message short; the theme name is always shown in the status bar.
		m.setKeyStatus("Theme changed", false)
	case "T":
		m.setKeyStatus("TUI is read-only: saving theme is disabled", true)
	default:
		return *m, nil, false
	}
	return *m, cmd, true
}

// viewStep says whether key moves to the next view (true) or the previous one,
// and whether it does either.
func (m *Model) viewStep(key string) (next, ok bool) {
	// When the output-command toast is visible, view-cycling keys act on pane 3
	// whichever pane is focused, so the command preview tracks.
	if m.focused != PaneContent && !m.showingOutputCommand() {
		return false, false
	}
	switch key {
	case m.keyNextView:
		return true, true
	case m.keyPrevView:
		return false, true
	case "l", "right":
		return true, true
	case "h", "left":
		return false, true
	}
	return false, false
}

func (m *Model) showingOutputCommand() bool {
	return m.toastSticky && strings.TrimSpace(m.opensslCommandText) != ""
}

// copyFocused copies what the focused pane shows, or the output command if that
// is on screen.
func (m *Model) copyFocused() tea.Cmd {
	if m.showingOutputCommand() {
		return m.copyToClipboardStatusCmd(m.opensslCommandText, "Output command")
	}
	switch m.focused {
	case PaneFiles:
		if path := m.filePane.CurrentEntryPath(); path != "" {
			return m.copyToClipboardCmd(path, "Path")
		}
	case PaneInfo:
		if m.infoPane.CanCopy() {
			return m.copyToClipboardCmd(m.infoPane.CopyText(), "Summary")
		}
	case PaneContent:
		if m.selectedFile != "" && m.contentPane.CanCopy() {
			return m.copyToClipboardCmd(m.contentPane.CopyText(), m.contentPane.CopyLabel())
		}
	}
	return nil
}

func (m *Model) toggleHelp() {
	m.showHelp = !m.showHelp
	if m.showHelp {
		m.focused = PaneContent
		m.helpPane.SetContent(m.helpText())
	}
}

// refreshHelp redraws the help text, which depends on the layout and the theme.
func (m *Model) refreshHelp() {
	if m.showHelp {
		m.helpPane.SetContent(m.helpText())
	}
}

func (m *Model) toggleShowAllFiles() {
	showAll := m.filePane.ToggleShowAll()
	if m.selectedFile != "" {
		m.filePane.SelectFile(m.selectedFile)
	}
	if showAll {
		m.setKeyStatus("Files: showing all files (including hidden)", false)
	} else {
		m.setKeyStatus("Files: showing cert/key file types only", false)
	}
}

// setKeyStatus shows the outcome of a key. An error goes at the next key that
// moves around.
func (m *Model) setKeyStatus(text string, isErr bool) {
	m.statusMsg = text
	m.statusIsErr = isErr
	m.statusAutoClearOnNav = isErr
}

func (m Model) toggleReadOnlyActions() (tea.Model, tea.Cmd) {
	if m.selectedFile != "" {
		if m.selectedType == "" || m.selectedType == cert.FileTypeUnknown {
			if ft, err := cert.DetectType(m.selectedFile); err == nil {
				m.selectedType = ft
			}
		}
		m.actionPanel.SetActions(m.selectedType)
		if len(m.actionPanel.actions) == 0 {
			m.setKeyStatus("No read-only actions for this file type", true)
			return m, nil
		}
		m.actionPanel.Toggle()
		return m, nil
	}

	path := m.filePane.CurrentFilePath()
	if path == "" {
		m.setKeyStatus("Select a file first to show actions", true)
		return m, nil
	}

	nextModel, cmd := m.updateFileSelected(FileSelectedMsg{Path: path})
	next := nextModel.(Model)
	if ft, err := cert.DetectType(path); err == nil {
		next.selectedType = ft
	}
	next.actionPanel.SetActions(next.selectedType)
	if len(next.actionPanel.actions) == 0 {
		next.setKeyStatus("No read-only actions for this file type", true)
		return next, cmd
	}
	next.actionPanel.Toggle()
	return next, cmd
}

func (m *Model) cycleTheme(next bool) {
	names := ThemeNames()
	if len(names) == 0 {
		return
	}

	idx := 0
	for i, name := range names {
		if name == m.themeName {
			idx = i
			break
		}
	}

	if next {
		idx = (idx + 1) % len(names)
	} else {
		idx = (idx - 1 + len(names)) % len(names)
	}

	m.themeName = names[idx]
	ApplyTheme(ThemeByName(m.themeName))
}

func (m Model) updateFocusedPane(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch m.focused {
	case PaneFiles:
		return m, m.filePane.Update(msg)
	case PaneInfo:
		return m, m.infoPane.Update(msg)
	case PaneContent:
		if m.showHelp {
			return m, m.helpPane.Update(msg)
		}
		return m, m.contentPane.Update(msg)
	default:
		return m, nil
	}
}
func (m *Model) dismissToast() {
	m.toastText = ""
	m.toastSticky = false
	m.opensslCommandText = ""
}

func (m *Model) armQuitPrompt() {
	m.quitArmed = true
	m.statusMsg = quitConfirmPrompt
	m.statusIsErr = false
	m.statusAutoClearOnNav = false
	m.toastText = quitConfirmPrompt
	m.toastSticky = false
	m.opensslCommandText = ""
}

func (m *Model) disarmQuitPrompt() {
	if !m.quitArmed {
		return
	}
	m.quitArmed = false
	if m.statusMsg == quitConfirmPrompt {
		m.statusMsg = ""
		m.statusIsErr = false
		m.statusAutoClearOnNav = false
	}
	if m.toastText == quitConfirmPrompt {
		m.dismissToast()
	}
}

func (m *Model) maybeClearQuitPrompt(key string) {
	if !m.quitArmed {
		return
	}
	switch key {
	case "q", "esc":
		return
	default:
		m.disarmQuitPrompt()
	}
}

func (m *Model) maybeClearCopyStatus(key string) {
	if !m.statusAutoClearOnNav {
		return
	}

	switch key {
	case
		// Pane switching and zoom.
		"tab", "shift+tab", "1", "2", "3", "z",
		// View switching.
		m.keyNextView, m.keyPrevView,
		// Common navigation keys across panes.
		"up", "down", "j", "k", "pgup", "pgdown", "ctrl+u", "ctrl+d", "g", "G", "h", "l", "left", "right", "enter",
		m.keyResizeFileLess, m.keyResizeFileMore, m.keyResizeSummaryLess, m.keyResizeSummaryMore,
		"ctrl+left", "ctrl+right", "ctrl+up", "ctrl+down":
		m.statusMsg = ""
		m.statusIsErr = false
		m.statusAutoClearOnNav = false
	}
}
