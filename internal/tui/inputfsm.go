package tui

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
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
		if len(m.input.value) > 0 {
			m.input.value = m.input.value[:len(m.input.value)-1]
		}
		return m, nil

	case "ctrl+u":
		m.input.value = ""
		return m, nil

	default:
		if len(msg.String()) == 1 || msg.String() == " " {
			m.input.value += msg.String()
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
	dir := m.filePane.dir

	resolveInDir := func(v string) string {
		if filepath.IsAbs(v) {
			return v
		}
		return filepath.Join(dir, v)
	}

	switch action {
	case "expiry-days":
		daysText := strings.TrimSpace(value)
		days, err := strconv.Atoi(daysText)
		if err != nil || days < 0 {
			m.input.beginWithValue("text", "Days threshold: ", daysText, "expiry-days")
			m.input.note = "Enter a non-negative whole number"
			return m, nil
		}
		return m, func() tea.Msg {
			r, err := m.engine.Expiry(context.Background(), m.selectedFile, days)
			if err != nil {
				return ActionResultMsg{Message: err.Error(), Details: err.Error(), IsErr: true}
			}
			if r.Valid {
				msg := fmt.Sprintf("Valid for %d more days (expires %s)", r.DaysLeft, r.ExpiryDate)
				return ActionResultMsg{Message: msg, Details: msg}
			}
			msg := fmt.Sprintf("Expires within %d days! (%s)", days, r.ExpiryDate)
			return ActionResultMsg{Message: msg, Details: msg, IsErr: true}
		}

	case "pfx-view-password":
		path := ""
		if m.input.context != nil {
			path = m.input.context["path"]
		}
		m.input.context = nil
		if strings.TrimSpace(path) == "" {
			return m, nil
		}
		if m.pfxPasswords == nil {
			m.pfxPasswords = map[string]string{}
		}
		m.pfxPasswords[path] = value

		cmds := []tea.Cmd{m.loadCertSummary(path)}
		switch m.contentPane.Mode() {
		case contentPaneModeDetails, contentPaneModeDetailsNoBag:
			m.contentPane.SetLoading()
			cmds = append(cmds, m.loadContentDetails(path))
		}
		return m, tea.Batch(cmds...)

	case "verify":
		caPath := resolveInDir(value)
		return m, func() tea.Msg {
			r, err := m.engine.VerifyChain(context.Background(), m.selectedFile, caPath)
			if err != nil {
				return ActionResultMsg{Message: err.Error(), Details: err.Error(), IsErr: true}
			}
			if r.Valid {
				details := r.Output
				if strings.TrimSpace(details) == "" {
					details = "Certificate chain verified"
				}
				return ActionResultMsg{Message: "Certificate chain verified", Details: details}
			}
			msg := "Chain verification failed"
			if r.Details != "" {
				msg += ": " + r.Details
			}
			details := r.Output
			if strings.TrimSpace(details) == "" {
				details = msg
			}
			return ActionResultMsg{Message: msg, Details: details, IsErr: true}
		}

	case "match-key":
		if m.input.context == nil {
			m.input.context = map[string]string{}
		}
		m.input.context["key"] = resolveInDir(value)
		m.input.begin("password", "Private key password (empty for none): ", "match-exec")
		return m, nil

	case "match-exec":
		keyPath := m.input.context["key"]
		m.input.context = nil
		keyPassword := value
		return m, func() tea.Msg {
			r, err := m.engine.MatchKeyToCert(context.Background(), m.selectedFile, keyPath, keyPassword)
			if err != nil {
				return ActionResultMsg{Message: err.Error(), Details: err.Error(), IsErr: true}
			}
			if r.Match {
				msg := "Private key matches certificate"
				return ActionResultMsg{Message: msg, Details: msg}
			}
			msg := "Private key does NOT match certificate"
			return ActionResultMsg{Message: msg, Details: msg, IsErr: true}
		}
	}

	return m, nil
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
		note = " [" + strings.TrimSpace(m.input.note) + "]"
	}

	cursor := lipgloss.NewStyle().
		Foreground(accentColor).
		Render("_")
	cursorW := lipgloss.Width("_")

	renderValue := m.input.value
	if m.input.mode == "password" {
		renderValue = strings.Repeat("*", len(m.input.value))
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
