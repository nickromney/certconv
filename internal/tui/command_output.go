package tui

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/nickromney/certconv/internal/cert"
)

func envKey(name string, def string) string {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def
	}
	return v
}

func envBool(name string, def bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(name)))
	if v == "" {
		return def
	}
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}

type clipboardCmd struct {
	name string
	args []string
}

func clipboardCandidates() []clipboardCmd {
	return []clipboardCmd{
		{name: "pbcopy"},
		{name: "wl-copy"},
		{name: "xclip", args: []string{"-selection", "clipboard"}},
		{name: "xsel", args: []string{"--clipboard", "--input"}},
		// Windows / WSL.
		{name: "clip.exe"},
		{name: "clip"},
	}
}

func writeClipboard(text string) error {
	var chosen *clipboardCmd
	candidates := clipboardCandidates()
	for i := range candidates {
		if _, err := exec.LookPath(candidates[i].name); err == nil {
			chosen = &candidates[i]
			break
		}
	}
	if chosen == nil {
		var names []string
		for _, c := range candidates {
			names = append(names, c.name)
		}
		return fmt.Errorf("no clipboard tool found (tried: %s)", strings.Join(names, ", "))
	}
	cmd := exec.Command(chosen.name, chosen.args...)
	cmd.Stdin = strings.NewReader(text)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("failed to copy to clipboard: %w", err)
	}
	return nil
}

func (m Model) copyToClipboardStatusCmd(text string, label string) tea.Cmd {
	return func() tea.Msg {
		if strings.TrimSpace(text) == "" {
			return StatusMsg{Text: "Nothing to copy", IsErr: true}
		}
		if err := writeClipboard(text); err != nil {
			return StatusMsg{Text: err.Error(), IsErr: true}
		}
		return StatusMsg{Text: label + " copied to clipboard", IsErr: false}
	}
}

func (m Model) copyToClipboardCmd(text string, label string) tea.Cmd {
	return func() tea.Msg {
		if strings.TrimSpace(text) == "" {
			return StatusMsg{Text: "Nothing to copy", IsErr: true}
		}
		if err := writeClipboard(text); err != nil {
			return StatusMsg{Text: err.Error(), IsErr: true}
		}
		return ToastMsg{Text: label + " copied to clipboard"}
	}
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func rawContentOutputCommand(path string) string {
	if _, err := exec.LookPath("bat"); err == nil {
		return "bat --plain --paging=never < " + shellQuote(path)
	}
	return "cat < " + shellQuote(path)
}

func oneLineOutputCommand(path string) string {
	if _, err := exec.LookPath("bat"); err == nil {
		return "bat --plain --paging=never < " + shellQuote(path) + " | tr -d '\\r\\n' && printf '\\n'"
	}
	return "tr -d '\\r\\n' < " + shellQuote(path) + " && printf '\\n'"
}

func (m Model) showOpenSSLCommand() (tea.Model, tea.Cmd) {
	cmd, err := m.opensslCommandForCurrentContext()
	if err != nil {
		m.opensslCommandText = ""
		m.toastText = "Output command unavailable:\n" + err.Error() + "\n\nEsc/o to close"
		m.toastSticky = true
		m.statusMsg = "Output command unavailable: " + err.Error()
		m.statusIsErr = true
		m.statusAutoClearOnNav = true
		return m, nil
	}

	m.opensslCommandText = cmd
	m.toastText = "Output command:\n" + cmd + "\n\nEsc/o to close   " + m.keyCopy + " to copy"
	m.toastSticky = true
	m.statusMsg = "Output command ready (" + m.keyCopy + " to copy, Esc/o to close)"
	m.statusIsErr = false
	m.statusAutoClearOnNav = false
	return m, nil
}

func (m *Model) syncOpenSSLToastForContext() {
	if !m.toastSticky || strings.TrimSpace(m.opensslCommandText) == "" {
		return
	}

	cmd, err := m.opensslCommandForCurrentContext()
	if err != nil {
		m.opensslCommandText = ""
		m.toastText = "Output command unavailable:\n" + err.Error() + "\n\nEsc/o to close"
		return
	}
	m.opensslCommandText = cmd
	m.toastText = "Output command:\n" + cmd + "\n\nEsc/o to close   " + m.keyCopy + " to copy"
}

func (in viewInputs) opensslPassInArg() string {
	if in.passwordKnown && in.password == "" {
		return "pass:''"
	}
	return "pass:'<password>'"
}

func (m Model) opensslCommandForCurrentContext() (string, error) {
	path := strings.TrimSpace(m.selectedFile)
	if path == "" {
		path = strings.TrimSpace(m.filePane.CurrentFilePath())
	}
	if path == "" {
		return "", fmt.Errorf("select a file first")
	}

	ft := m.selectedType
	if ft == "" || ft == cert.FileTypeUnknown {
		detected, err := cert.DetectType(path)
		if err != nil {
			return "", err
		}
		ft = detected
	}

	in := m.viewInputs(path, ft)
	attempts := []struct {
		name string
		fn   func(viewInputs) (string, error)
	}{
		{"content view", contentViews[m.contentPane.Mode()].command},
		{"summary", opensslSummaryCommand},
		{"details", opensslDetailsCommand},
	}

	var errs []string
	for _, r := range attempts {
		cmd, err := r.fn(in)
		if err == nil && strings.TrimSpace(cmd) != "" {
			return cmd, nil
		}
		if err != nil {
			errs = append(errs, r.name+": "+err.Error())
		}
	}
	return "", errors.New(strings.Join(errs, "; "))
}

func opensslSummaryCommand(in viewInputs) (string, error) {
	p := shellQuote(in.path)
	switch in.fileType {
	case cert.FileTypeCert, cert.FileTypeCombined:
		return "openssl x509 -in " + p + " -noout -subject -issuer -dates -serial", nil
	case cert.FileTypeDER:
		return "openssl x509 -in " + p + " -inform DER -noout -subject -issuer -dates -serial", nil
	case cert.FileTypePFX:
		return "openssl pkcs12 -in " + p + " -nokeys -passin " + in.opensslPassInArg() + " | openssl x509 -noout -subject -issuer -dates -serial", nil
	default:
		return "", fmt.Errorf("no equivalent OpenSSL summary command for %s", in.fileType)
	}
}

func opensslDetailsCommand(in viewInputs) (string, error) {
	p := shellQuote(in.path)
	switch in.fileType {
	case cert.FileTypeCert, cert.FileTypeCombined:
		return "openssl x509 -in " + p + " -text -noout", nil
	case cert.FileTypeDER:
		return "openssl x509 -in " + p + " -inform DER -text -noout", nil
	case cert.FileTypePFX:
		return "openssl pkcs12 -in " + p + " -nokeys -passin " + in.opensslPassInArg() + " | openssl x509 -text -noout", nil
	case cert.FileTypeKey:
		return "openssl pkey -in " + p + " -text -noout", nil
	case cert.FileTypePublicKey:
		line, err := cert.ReadFirstNonEmptyLine(in.path)
		if err == nil && strings.HasPrefix(strings.TrimSpace(line), "ssh-") {
			return "", fmt.Errorf("OpenSSH public-key view has no direct OpenSSL equivalent")
		}
		return "openssl pkey -pubin -in " + p + " -text -noout", nil
	default:
		return "", fmt.Errorf("no equivalent OpenSSL details command for %s", in.fileType)
	}
}

func opensslModulusCommand(in viewInputs) (string, error) {
	p := shellQuote(in.path)
	switch in.fileType {
	case cert.FileTypeCert, cert.FileTypeCombined:
		return "openssl x509 -in " + p + " -noout -modulus", nil
	case cert.FileTypeDER:
		return "openssl x509 -in " + p + " -inform DER -noout -modulus", nil
	case cert.FileTypeKey:
		return "openssl rsa -in " + p + " -noout -modulus", nil
	case cert.FileTypePublicKey:
		line, err := cert.ReadFirstNonEmptyLine(in.path)
		if err == nil && strings.HasPrefix(strings.TrimSpace(line), "ssh-") {
			return "", fmt.Errorf("OpenSSH public-key modulus is not available via OpenSSL rsa -modulus")
		}
		return "openssl rsa -pubin -in " + p + " -noout -modulus", nil
	default:
		return "", fmt.Errorf("no equivalent OpenSSL modulus command for %s", in.fileType)
	}
}

func opensslDetailsNoBagCommand(in viewInputs) (string, error) {
	base, err := opensslDetailsCommand(in)
	if err != nil {
		return "", err
	}
	return base + " | awk 'BEGIN{skip=0} /^ *Bag Attributes$/{skip=1;next} skip && /^-----BEGIN /{skip=0} !skip {print}'", nil
}

func opensslBase64Command(in viewInputs) (string, error) {
	return "openssl base64 -A < " + shellQuote(in.path) + " && printf '\\n'", nil
}

func opensslDERBase64Command(in viewInputs) (string, error) {
	switch in.fileType {
	case cert.FileTypeCert, cert.FileTypeCombined:
		return "openssl x509 -in " + shellQuote(in.path) + " -outform DER | openssl base64 -A && printf '\\n'", nil
	case cert.FileTypeDER:
		return opensslBase64Command(in)
	default:
		return "", fmt.Errorf("no direct DER base64 OpenSSL command for %s", in.fileType)
	}
}

func opensslPFXBase64Command(in viewInputs) (string, error) {
	if in.keyPath == "" {
		return "", fmt.Errorf("no matching key available for PFX base64 preview")
	}
	switch in.fileType {
	case cert.FileTypeCert, cert.FileTypeCombined:
		return "openssl pkcs12 -export -inkey " + shellQuote(in.keyPath) +
			" -in " + shellQuote(in.path) +
			" -passout pass:'' | openssl base64 -A && printf '\\n'", nil
	default:
		return "", fmt.Errorf("no direct PFX base64 OpenSSL command for %s", in.fileType)
	}
}

func (m Model) cycleContentPane(next bool) (tea.Model, tea.Cmd) {
	if m.selectedFile == "" {
		return m, nil
	}

	m.maybeClearCopyStatus(func() string {
		if next {
			return m.keyNextView
		}
		return m.keyPrevView
	}())

	cmd := m.contentPane.cycle(next, m.viewInputs(m.selectedFile, m.selectedType))
	m.syncOpenSSLToastForContext()
	return m, cmd
}
