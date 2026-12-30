package tui

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/nickromney/certconv/internal/safetext"
)

// inputState holds the transient state for multi-step input prompts
// (e.g. password entry, file path entry for actions).
type inputState struct {
	mode    string // "" = none, "password", "text"
	prompt  string
	value   string
	note    string
	action  string            // which action triggered input
	context map[string]string // carries values between multi-step prompts
}

func (is *inputState) active() bool {
	return is.mode != ""
}

func (is *inputState) reset() {
	is.mode = ""
	is.action = ""
	is.context = nil
	is.note = ""
	is.value = ""
	is.prompt = ""
}

func (is *inputState) begin(mode, prompt, action string) {
	is.mode = mode
	is.prompt = prompt
	is.value = ""
	is.action = action
}

func (is *inputState) beginWithValue(mode, prompt, value, action string) {
	is.mode = mode
	is.prompt = prompt
	is.value = value
	is.action = action
}

// handleInputKey processes key presses when in input mode.
func (m Model) handleInputKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.input.reset()
		return m, nil

	case "enter":
		value := m.input.value
		action := m.input.action
		m.input.mode = ""
		m.input.note = ""
		return m.processInputResult(action, value)

	case "backspace":
		if _, size := utf8.DecodeLastRuneInString(m.input.value); size > 0 {
			m.input.value = m.input.value[:len(m.input.value)-size]
		}
		return m, nil

	case "ctrl+u":
		m.input.value = ""
		return m, nil

	default:
		// More than one rune arrives when text is pasted.
		if (msg.Type == tea.KeyRunes || msg.Type == tea.KeySpace) && !msg.Alt {
			m.input.value += strings.TrimRight(string(msg.Runes), "\r\n")
		}
		return m, nil
	}
}

// handleAction processes an action selection and sets up input prompts.
func (m *Model) handleAction(id string) tea.Cmd {
	switch id {
	case "expiry":
		m.input.beginWithValue("text", "Days threshold: ", "30", "expiry-days")
		return nil

	case "verify":
		m.input.begin("text", "CA bundle path: ", "verify")
		return nil

	case "match":
		m.input.begin("text", "Private key path: ", "match-key")
		m.input.context = map[string]string{}
		return nil
	}

	return nil
}

// processInputResult executes the action after input is collected.
func (m Model) processInputResult(action, value string) (tea.Model, tea.Cmd) {
	switch action {
	case "expiry-days":
		return m.submitExpiryDays(value)
	case "pfx-view-password":
		return m.submitPFXPassword(value)
	case "verify":
		return m, m.verifyCmd(m.resolveInDir(value))
	case "match-key":
		return m.submitMatchKey(value)
	case "match-exec":
		keyPath := m.input.context["key"]
		m.input.context = nil
		return m, m.matchCmd(keyPath, value)
	}
	return m, nil
}

// resolveInDir reads a typed path as relative to the file pane's directory.
func (m Model) resolveInDir(path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(m.filePane.dir, path)
}

func (m Model) submitExpiryDays(value string) (tea.Model, tea.Cmd) {
	daysText := strings.TrimSpace(value)
	days, err := strconv.Atoi(daysText)
	if err != nil || days < 0 {
		m.input.beginWithValue("text", "Days threshold: ", daysText, "expiry-days")
		m.input.note = "Enter a non-negative whole number"
		return m, nil
	}
	return m, m.expiryCmd(days)
}

func (m Model) submitPFXPassword(password string) (tea.Model, tea.Cmd) {
	path := m.input.context["path"]
	m.input.context = nil
	if strings.TrimSpace(path) == "" {
		return m, nil
	}
	if m.pfxPasswords == nil {
		m.pfxPasswords = map[string]string{}
	}
	m.pfxPasswords[path] = password
	if path != m.selectedFile {
		// Another file was selected while the prompt was open.
		return m, nil
	}

	load := m.contentPane.invalidate(needsPassword, m.viewInputs(path, m.selectedType))
	return m, tea.Batch(m.loadCertSummary(path), load)
}

func (m Model) submitMatchKey(value string) (tea.Model, tea.Cmd) {
	if m.input.context == nil {
		m.input.context = map[string]string{}
	}
	m.input.context["key"] = m.resolveInDir(value)
	m.input.begin("password", "Private key password (empty for none): ", "match-exec")
	return m, nil
}

func (m Model) expiryCmd(days int) tea.Cmd {
	return func() tea.Msg {
		r, err := m.engine.Expiry(context.Background(), m.selectedFile, days)
		if err != nil {
			return m.checkResult(err.Error(), "", false)
		}
		if r.Valid {
			return m.checkResult(fmt.Sprintf("Valid for %d more days (expires %s)", r.DaysLeft, r.ExpiryDate), "", true)
		}
		if r.NotYetValid {
			return m.checkResult(fmt.Sprintf("Not valid yet (expires %s)", r.ExpiryDate), "", false)
		}
		return m.checkResult(fmt.Sprintf("Expires within %d days! (%s)", days, r.ExpiryDate), "", false)
	}
}

func (m Model) verifyCmd(caPath string) tea.Cmd {
	return func() tea.Msg {
		r, err := m.engine.VerifyChain(context.Background(), m.selectedFile, caPath)
		if err != nil {
			return m.checkResult(err.Error(), "", false)
		}
		if r.Valid {
			return m.checkResult("Certificate chain verified", r.Output, true)
		}
		msg := "Chain verification failed"
		if r.Details != "" {
			msg += ": " + r.Details
		}
		return m.checkResult(msg, r.Output, false)
	}
}

func (m Model) matchCmd(keyPath, keyPassword string) tea.Cmd {
	return func() tea.Msg {
		r, err := m.engine.MatchKeyToCert(context.Background(), m.selectedFile, keyPath, keyPassword)
		if err != nil {
			return m.checkResult(err.Error(), "", false)
		}
		if r.Match {
			return m.checkResult("Private key matches certificate", "", true)
		}
		return m.checkResult("Private key does NOT match certificate", "", false)
	}
}

// checkResult reports a finished check of the selected file. Without details, the message is shown in
// their place.
func (m Model) checkResult(msg, details string, ok bool) ActionResultMsg {
	if strings.TrimSpace(details) == "" {
		details = msg
	}
	return ActionResultMsg{Path: m.selectedFile, Selection: m.selection, Message: msg, Details: details, IsErr: !ok}
}

// renderInput renders the input prompt bar.
func (m Model) renderInput() string {
	totalW := m.width
	if totalW <= 0 {
		totalW = 80
	}
	if totalW <= 2 {
		return strings.Repeat(" ", totalW)
	}
	innerW := totalW - 2

	prompt := lipgloss.NewStyle().
		Foreground(accentColor).
		Bold(true)

	note := ""
	if strings.TrimSpace(m.input.note) != "" {
		note = " [" + safetext.Line(strings.TrimSpace(m.input.note)) + "]"
	}

	cursor := lipgloss.NewStyle().
		Foreground(accentColor).
		Render("_")
	cursorW := lipgloss.Width("_")

	renderValue := safetext.Line(m.input.value)
	if m.input.mode == "password" {
		renderValue = strings.Repeat("*", utf8.RuneCountInString(m.input.value))
	}
	valueStyle := lipgloss.NewStyle().
		Foreground(textColor)

	valueMin := 0
	if renderValue != "" {
		valueMin = 1
	}
	promptMax := max(0, innerW-cursorW-valueMin)
	promptText := truncateEndWidth(m.input.prompt, promptMax)
	valueMax := max(0, innerW-lipgloss.Width(promptText)-cursorW)
	valueText := truncateEndWidth(renderValue, valueMax)

	content := prompt.Render(promptText) + valueStyle.Render(valueText) + cursor
	used := lipgloss.Width(promptText) + lipgloss.Width(valueText) + cursorW

	if note != "" && used < innerW {
		noteText := truncateEndWidth(note, innerW-used)
		content += errorStyle.Render(noteText)
		used += lipgloss.Width(noteText)
	}

	if used < innerW {
		hint := truncateEndWidth("  (enter to confirm, esc to cancel)", innerW-used)
		content += lipgloss.NewStyle().Foreground(dimColor).Render(hint)
	}

	return statusBarStyle.Render(padWidth(content, innerW))
}
