package tui

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/nickromney/certconv/internal/cert"
	"github.com/nickromney/certconv/internal/config"
)

// What a key does if the config file binds one that is also built in: quit, zoom
// and the ctrl+arrow keys keep their meaning, and other letters lose it.
func TestUpdateKey_ConfiguredKeysThatAreAlsoBuiltIn(t *testing.T) {
	press := func(bind func(*config.KeysConfig), msg tea.KeyMsg) Model {
		cfg := config.Default()
		bind(&cfg.Keys)
		m := New(cert.NewDefaultEngine(), cfg, t.TempDir())
		next, _ := m.updateKey(msg)
		return next.(Model)
	}
	letter := func(r rune) tea.KeyMsg { return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}} }

	if m := press(func(k *config.KeysConfig) { k.ResizeFileLess = "q" }, letter('q')); !m.quitArmed || m.filePanePct != 28 {
		t.Errorf("q: quit armed %v, file pane %d%%", m.quitArmed, m.filePanePct)
	}
	if m := press(func(k *config.KeysConfig) { k.ResizeFileLess = "z" }, letter('z')); !m.zoomContent || m.filePanePct != 28 {
		t.Errorf("z: zoom %v, file pane %d%%", m.zoomContent, m.filePanePct)
	}
	if m := press(func(k *config.KeysConfig) { k.ResizeFileLess = "ctrl+up" }, tea.KeyMsg{Type: tea.KeyCtrlUp}); m.summaryPanePct != 40 || m.filePanePct != 28 {
		t.Errorf("ctrl+up: summary %d%%, file pane %d%%", m.summaryPanePct, m.filePanePct)
	}
	if m := press(func(k *config.KeysConfig) { k.ResizeFileLess = "u" }, letter('u')); m.showHelp || m.filePanePct != 26 {
		t.Errorf("u bound to resize: help %v, file pane %d%%", m.showHelp, m.filePanePct)
	}
	if m := press(func(k *config.KeysConfig) { k.Copy = "u" }, letter('u')); m.showHelp {
		t.Error("u bound to copy opened the help")
	}
}
