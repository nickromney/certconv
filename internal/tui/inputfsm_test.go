package tui

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/nickromney/certconv/internal/cert"
	"github.com/nickromney/certconv/internal/config"
	"github.com/nickromney/certconv/test/testutil"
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

func TestProcessInputResult_ReportsEachCheck(t *testing.T) {
	pair, other := testutil.MakeCertPair(t), testutil.MakeCertPair(t)

	for _, tc := range []struct {
		name, action, value string
		context             map[string]string
		wantMessage         string // a regular expression
		wantErr             bool
	}{
		{"expiry valid", "expiry-days", " 0 ", nil, `^Valid for \d+ more days \(expires .+\)$`, false},
		{"expiry too soon", "expiry-days", "99999", nil, `^Expires within 99999 days! \(.+\)$`, true},
		{"chain verified", "verify", filepath.Base(pair.CertPath), nil, `^Certificate chain verified$`, false},
		{"chain refused", "verify", other.CertPath, nil, `^Chain verification failed`, true},
		{"key matches", "match-exec", "", map[string]string{"key": pair.KeyPath}, `^Private key matches certificate$`, false},
		{"key of another certificate", "match-exec", "", map[string]string{"key": other.KeyPath}, `^Private key does NOT match certificate$`, true},
		{"key missing", "match-exec", "", map[string]string{"key": pair.KeyPath + ".gone"}, `.`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := New(cert.NewDefaultEngine(), config.Config{}, filepath.Dir(pair.CertPath))
			m.selectedFile = pair.CertPath
			m.input.context = tc.context

			_, cmd := m.processInputResult(tc.action, tc.value)
			if cmd == nil {
				t.Fatal("expected a command")
			}
			got, ok := cmd().(ActionResultMsg)
			if !ok {
				t.Fatalf("expected ActionResultMsg, got %T", got)
			}
			if !regexp.MustCompile(tc.wantMessage).MatchString(got.Message) || got.IsErr != tc.wantErr {
				t.Fatalf("got %+v", got)
			}
			if strings.TrimSpace(got.Details) == "" {
				t.Fatal("expected details")
			}
		})
	}
}

// A password typed or pasted with characters outside ASCII is taken whole, and
// backspace removes one character of it.
func TestInput_AcceptsEveryCharacter(t *testing.T) {
	m := Model{}
	m.input.begin("password", "Password: ", "noop")
	send := func(k tea.KeyMsg) {
		next, _ := m.handleInputKey(k)
		m = next.(Model)
	}
	send(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("pä")})
	send(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune(" ")})
	send(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("pasted€\n"), Paste: true})
	if want := "pä pasted€"; m.input.value != want {
		t.Fatalf("got %q, want %q", m.input.value, want)
	}
	if out := m.renderInput(); strings.Count(out, "*") != 10 {
		t.Errorf("expected 10 asterisks, got %q", out)
	}
	send(tea.KeyMsg{Type: tea.KeyBackspace})
	if want := "pä pasted"; m.input.value != want {
		t.Errorf("after backspace: got %q, want %q", m.input.value, want)
	}
	send(tea.KeyMsg{Type: tea.KeyLeft})
	send(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("x"), Alt: true})
	if want := "pä pasted"; m.input.value != want {
		t.Errorf("a key that is not text changed the value to %q", m.input.value)
	}
}

func TestExpiryCheck_NotYetValid(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(48 * time.Hour), NotAfter: time.Now().Add(9999 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "later.der")
	if err := os.WriteFile(path, der, 0o600); err != nil {
		t.Fatal(err)
	}
	m := Model{engine: cert.NewDefaultEngine(), selectedFile: path}
	if got := fmt.Sprintf("%+v", m.expiryCmd(30)()); !strings.Contains(got, "Not valid yet") {
		t.Errorf("got %s", got)
	}
}
