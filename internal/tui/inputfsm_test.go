package tui

import (
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func TestInputState_BeginResetActive(t *testing.T) {
	var is inputState
	if is.active() {
		t.Fatalf("expected inactive")
	}

	is.begin("text", "Hello: ", "verify")
	if !is.active() {
		t.Fatalf("expected active")
	}
	if is.mode != "text" || is.prompt != "Hello: " || is.action != "verify" {
		t.Fatalf("unexpected state: %+v", is)
	}

	is.reset()
	if is.active() {
		t.Fatalf("expected inactive after reset")
	}
	if is.mode != "" || is.prompt != "" || is.action != "" || is.value != "" || is.note != "" || is.context != nil {
		t.Fatalf("expected fully reset, got: %+v", is)
	}
}

func TestInputState_BeginWithValue(t *testing.T) {
	var is inputState
	is.beginWithValue("text", "Output: ", "x.pem", "to-der")
	if is.mode != "text" || is.prompt != "Output: " || is.value != "x.pem" || is.action != "to-der" {
		t.Fatalf("unexpected state: %+v", is)
	}
}

func TestRenderInput_MasksPassword(t *testing.T) {
	m := Model{}
	m.input.begin("password", "Password: ", "noop")
	m.input.value = "secret"

	out := m.renderInput()
	if strings.Contains(out, "secret") {
		t.Fatalf("expected password to be masked")
	}
	if !strings.Contains(out, "******") {
		t.Fatalf("expected masked asterisks, got: %q", out)
	}
	if !strings.Contains(out, "Password:") {
		t.Fatalf("expected prompt, got: %q", out)
	}
}

func TestHandleAction_Expiry_PromptsForDays(t *testing.T) {
	m := Model{}
	cmd := m.handleAction("expiry")
	if cmd != nil {
		t.Fatalf("expected no cmd")
	}
	if m.input.mode != "text" || m.input.action != "expiry-days" {
		t.Fatalf("unexpected input state: %+v", m.input)
	}
	if m.input.prompt != "Days threshold: " {
		t.Fatalf("unexpected prompt: %q", m.input.prompt)
	}
	if m.input.value != "30" {
		t.Fatalf("unexpected default days value: %q", m.input.value)
	}
}

func TestProcessInputResult_ExpiryDays_InvalidReprompts(t *testing.T) {
	m := Model{}
	next, cmd := m.processInputResult("expiry-days", "abc")
	if cmd != nil {
		t.Fatalf("expected no cmd")
	}
	m2 := next.(Model)
	if m2.input.action != "expiry-days" || m2.input.mode != "text" {
		t.Fatalf("expected expiry-days prompt, got %+v", m2.input)
	}
	if !strings.Contains(strings.ToLower(m2.input.note), "non-negative") {
		t.Fatalf("expected validation note, got %q", m2.input.note)
	}
}

func TestProcessInputResult_MatchKey_PromptsForKeyPassword(t *testing.T) {
	dir := t.TempDir()
	m := Model{
		filePane: filePane{dir: dir},
	}
	m.input.context = map[string]string{}

	next, cmd := m.processInputResult("match-key", "k.key")
	if cmd != nil {
		t.Fatalf("expected no cmd")
	}
	m2 := next.(Model)
	if m2.input.action != "match-exec" || m2.input.mode != "password" {
		t.Fatalf("unexpected next input: %+v", m2.input)
	}
	if got := m2.input.context["key"]; got != filepath.Join(dir, "k.key") {
		t.Fatalf("expected resolved key path, got %q", got)
	}
}

func TestHandleInputKey_TypingAndEscAndCtrlU(t *testing.T) {
	m := Model{}
	m.input.begin("text", "X: ", "noop")

	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("a")})
	m2 := next.(Model)
	if m2.input.value != "a" {
		t.Fatalf("expected value 'a', got %q", m2.input.value)
	}

	next, _ = m2.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("b")})
	m3 := next.(Model)
	if m3.input.value != "ab" {
		t.Fatalf("expected value 'ab', got %q", m3.input.value)
	}

	// Clear with ctrl+u.
	next, _ = m3.Update(tea.KeyMsg{Type: tea.KeyCtrlU})
	m4 := next.(Model)
	if m4.input.value != "" {
		t.Fatalf("expected cleared value, got %q", m4.input.value)
	}

	// Esc exits input mode.
	next, _ = m4.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m5 := next.(Model)
	if m5.input.active() {
		t.Fatalf("expected input inactive after esc")
	}
}
