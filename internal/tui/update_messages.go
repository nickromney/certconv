package tui

import (
	"context"
	"path/filepath"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/nickromney/certconv/internal/cert"
)

func (m Model) Init() tea.Cmd {
	if strings.TrimSpace(m.initialSelection) == "" {
		return tea.WindowSize()
	}
	path := m.initialSelection
	return tea.Batch(
		tea.WindowSize(),
		func() tea.Msg {
			return FileSelectedMsg{Path: path}
		},
	)
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		return m.updateWindowSize(msg)

	case tea.KeyMsg:
		return m.updateKey(msg)

	case FileFocusedMsg:
		return m.updateFileFocused(msg)

	case FileFocusDebouncedMsg:
		return m.updateFileFocusDebounced(msg)

	case FileSelectedMsg:
		return m.updateFileSelected(msg)

	case viewLoadedMsg:
		m.updateViewLoaded(msg)
		return m, nil

	case CertSummaryMsg:
		return m.updateCertSummary(msg)

	case ActionSelectedMsg:
		return m.updateActionSelected(msg)

	case ActionResultMsg:
		m.updateActionResult(msg)
		return m, nil

	case AutoKeyMatchMsg:
		cmd := m.updateAutoKeyMatch(msg)
		return m, cmd

	case StatusMsg:
		m.updateStatus(msg)
		return m, nil

	case ToastMsg:
		return m.updateToast(msg)

	case ToastDismissMsg:
		if !m.toastSticky {
			m.toastText = ""
		}
		return m, nil
	}

	return m, nil
}

// updateToast shows a toast, and dismisses it after a moment unless it is sticky.
func (m Model) updateToast(msg ToastMsg) (tea.Model, tea.Cmd) {
	m.toastText = msg.Text
	m.toastSticky = msg.Sticky
	m.statusMsg = msg.Text
	m.statusIsErr = false
	m.statusAutoClearOnNav = !msg.Sticky
	if msg.Sticky {
		return m, nil
	}
	return m, tea.Tick(1500*time.Millisecond, func(time.Time) tea.Msg {
		return ToastDismissMsg{}
	})
}

func (m Model) updateFileFocused(msg FileFocusedMsg) (tea.Model, tea.Cmd) {
	path := strings.TrimSpace(msg.Path)
	if path == "" {
		return m, nil
	}

	m.focusSeq++
	seq := m.focusSeq
	m.focusPath = path

	return m, tea.Tick(m.focusDebounce, func(time.Time) tea.Msg {
		return FileFocusDebouncedMsg{Path: path, Seq: seq}
	})
}

func (m Model) updateFileFocusDebounced(msg FileFocusDebouncedMsg) (tea.Model, tea.Cmd) {
	if msg.Seq != m.focusSeq {
		return m, nil
	}
	if strings.TrimSpace(msg.Path) == "" || msg.Path != m.focusPath {
		return m, nil
	}
	return m.updateFileSelected(FileSelectedMsg{Path: msg.Path})
}
func (m Model) updateFileSelected(msg FileSelectedMsg) (tea.Model, tea.Cmd) {
	path := m.absolutePath(msg.Path)

	// Invalidate any pending debounced focus.
	m.focusSeq++
	m.focusPath = ""

	// If the selection came from an external picker (fzf), keep the file pane
	// in sync by jumping to the file's directory and focusing it.
	m.filePane.SelectFile(path)

	// Cancel in-flight loads for the previous selection.
	if m.loadCancel != nil {
		m.loadCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.loadCtx = ctx
	m.loadCancel = cancel

	m.selectedFile = path
	m.selection++
	m.selectedType = cert.FileTypeUnknown
	m.autoMatchedKeyPath = ""
	m.statusMsg = ""
	m.infoPane.SetAutoKeyStatus("")
	in := m.viewInputs(path, m.selectedType)
	if m.eagerViews {
		if ft, err := cert.DetectType(path); err == nil {
			in.fileType = ft
		}
	}
	load := m.contentPane.selectFile(in, m.eagerViews)
	m.infoPane.SetLoading()
	m.syncOpenSSLToastForContext()

	return m, tea.Batch(load, m.loadCertSummary(path))
}

func (m Model) updateCertSummary(msg CertSummaryMsg) (tea.Model, tea.Cmd) {
	// Ignore stale results: for another file, for an earlier selection of this
	// one, or loaded before the password now held was entered.
	if msg.Path == "" || msg.Path != m.selectedFile || msg.Selection != m.selection ||
		msg.Password != m.pfxPassword(msg.Path) {
		return m, nil
	}

	if msg.Err != nil {
		// Keep file type + actions even on error so the UI doesn't get stuck on "unknown".
		if msg.Summary != nil {
			m.selectedType = msg.Summary.FileType
			m.actionPanel.SetActions(msg.Summary.FileType)
			m.syncOpenSSLToastForContext()
		}

		if cert.IsPFXIncorrectPassword(msg.Err) && msg.Summary != nil {
			m.infoPane.SetSummaryWithInlineError(msg.Summary, "PFX password required (cycle to Details to enter password).")
			return m, nil
		}

		if msg.Summary != nil {
			m.infoPane.SetSummaryWithInlineError(msg.Summary, msg.Err.Error())
			return m, nil
		}
		m.infoPane.SetError(msg.Err.Error())
		return m, nil
	}

	m.infoPane.SetSummary(msg.Summary)
	m.selectedType = msg.Summary.FileType
	m.actionPanel.SetActions(msg.Summary.FileType)
	m.syncOpenSSLToastForContext()

	// Opportunistic key matching.
	if m.autoMatchEnabled() {
		switch msg.Summary.FileType {
		case cert.FileTypeCombined:
			m.infoPane.SetAutoKeyStatus("Key: embedded (combined file)")
			return m, nil
		case cert.FileTypeCert, cert.FileTypeDER:
			m.infoPane.SetAutoKeyStatus("Key: searching...")
			return m, m.autoMatchKeyCmd(msg.Path)
		}
	}

	return m, nil
}

func (m *Model) updateAutoKeyMatch(msg AutoKeyMatchMsg) tea.Cmd {
	// Ignore stale results: for another file, or for an earlier selection of
	// this one, whose cancelled search would otherwise clear the current match.
	if msg.CertPath == "" || msg.CertPath != m.selectedFile || msg.Selection != m.selection {
		return nil
	}

	if msg.Err != nil {
		m.autoMatchedKeyPath = ""
		m.infoPane.SetAutoKeyStatus("Key: auto-match failed (" + msg.Err.Error() + ")")
		return nil
	}
	if strings.TrimSpace(msg.KeyPath) == "" {
		m.autoMatchedKeyPath = ""
		m.infoPane.SetAutoKeyStatus("Key: no match found in directory")
		return nil
	}
	m.autoMatchedKeyPath = msg.KeyPath
	m.infoPane.SetAutoKeyStatus("Key: " + filepath.Base(msg.KeyPath) + " (matches)")

	return m.contentPane.invalidate(needsKey, m.viewInputs(m.selectedFile, m.selectedType))
}

func (m Model) autoMatchEnabled() bool {
	return m.autoMatchKey
}

func (m Model) autoMatchKeyCmd(certPath string) tea.Cmd {
	return func() tea.Msg {
		keyPath, err := m.engine.FindMatchingKey(m.ctx(), certPath)
		return AutoKeyMatchMsg{CertPath: certPath, Selection: m.selection, KeyPath: keyPath, Err: err}
	}
}

func (m Model) updateActionSelected(msg ActionSelectedMsg) (tea.Model, tea.Cmd) {
	switch msg.ID {
	case "expiry", "match", "verify":
		return m, m.handleAction(msg.ID)
	default:
		m.statusMsg = "TUI write actions are disabled (read-only mode)"
		m.statusIsErr = true
		m.statusAutoClearOnNav = true
		return m, nil
	}
}

func (m *Model) updateActionResult(msg ActionResultMsg) {
	// Ignore stale results: for another file, or for an earlier selection of this one.
	if msg.Path != m.selectedFile || msg.Selection != m.selection {
		return
	}

	m.statusMsg = msg.Message
	m.statusIsErr = msg.IsErr
	m.filePane.loadDir()

	text := msg.Message
	if strings.TrimSpace(msg.Details) != "" {
		text = msg.Details
	}
	m.contentPane.SetLastAction(text, msg.IsErr)
}

func (m *Model) updateViewLoaded(msg viewLoadedMsg) {
	if !m.contentPane.finish(msg) || !cert.IsPFXIncorrectPassword(msg.err) {
		return
	}
	// Only prompt when the user explicitly tries to view details (pane 3).
	if m.focused != PaneContent || msg.view != contentPaneModeDetails || m.contentPane.Mode().loadedBy() != msg.view {
		return
	}
	note := "Incorrect password. Try again or press esc."
	if m.pfxPassword(m.selectedFile) == "" {
		if m.pfxEmptyRejected == nil {
			m.pfxEmptyRejected = map[string]bool{}
		}
		m.pfxEmptyRejected[m.selectedFile] = true
		note = "Empty password didn't work. Enter password or press esc."
	}
	m.beginPFXPasswordPrompt(m.selectedFile, note)
}

func (m *Model) updateStatus(msg StatusMsg) {
	m.statusMsg = msg.Text
	m.statusIsErr = msg.IsErr
}
