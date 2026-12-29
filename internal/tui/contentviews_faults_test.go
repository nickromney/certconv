package tui

// Faults the content pane had before its views were one table, each driven
// through Update with a real Model and the real engine: stale failures, late
// results, and loads reading Model state while Update changed it.

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/nickromney/certconv/internal/cert"
	"github.com/nickromney/certconv/internal/config"
	"github.com/nickromney/certconv/test/testutil"
)

type viewDriver struct {
	t *testing.T
	m Model
}

func newViewDriver(t *testing.T, dir string, eager bool) *viewDriver {
	t.Helper()
	t.Setenv("CERTCONV_EAGER_VIEWS", map[bool]string{true: "1", false: "0"}[eager])
	t.Setenv("CERTCONV_AUTO_MATCH_KEY", "1")
	cfg := config.Default()
	d := &viewDriver{t: t, m: New(cert.NewDefaultEngine(), cfg, dir)}
	d.settle(d.send(tea.WindowSizeMsg{Width: 300, Height: 200}))
	d.m.focused = PaneContent
	return d
}

// send delivers one message and returns the messages its commands produce,
// undelivered, in command order.
func (d *viewDriver) send(msg tea.Msg) []tea.Msg {
	next, cmd := d.m.Update(msg)
	d.m = next.(Model)
	return runCmds(cmd)
}

func runCmds(cmd tea.Cmd) []tea.Msg {
	if cmd == nil {
		return nil
	}
	msg := cmd()
	if batch, ok := msg.(tea.BatchMsg); ok {
		var out []tea.Msg
		for _, c := range batch {
			out = append(out, runCmds(c)...)
		}
		return out
	}
	return []tea.Msg{msg}
}

// settle delivers messages, and whatever they lead to, until nothing is left.
func (d *viewDriver) settle(msgs []tea.Msg) {
	for len(msgs) > 0 {
		msg := msgs[0]
		msgs = append(msgs[1:], d.send(msg)...)
	}
}

// settleExceptKey is settle, holding back the key search result.
func (d *viewDriver) settleExceptKey(msgs []tea.Msg) (held AutoKeyMatchMsg) {
	for len(msgs) > 0 {
		msg := msgs[0]
		msgs = msgs[1:]
		if k, ok := msg.(AutoKeyMatchMsg); ok {
			held = k
			continue
		}
		msgs = append(msgs, d.send(msg)...)
	}
	return held
}

func (d *viewDriver) key(k tea.KeyType) []tea.Msg { return d.send(tea.KeyMsg{Type: k}) }

// goTo cycles forward to a view, settling every load on the way but the last.
func (d *viewDriver) goTo(mode contentPaneMode) []tea.Msg {
	d.t.Helper()
	for range int(contentPaneModeCount) {
		out := d.key(tea.KeyRight)
		if d.m.contentPane.Mode() == mode {
			return out
		}
		d.settle(out)
		if d.m.input.active() {
			d.key(tea.KeyEsc)
		}
	}
	d.t.Fatalf("never reached view %q", mode.Title())
	return nil
}

func (d *viewDriver) screen() string { return d.m.contentPane.View(false) }

func (d *viewDriver) want(ok bool, what string) {
	d.t.Helper()
	if !ok {
		d.t.Errorf("FAULT: %s\n--- pane shows:\n%.300s", what, strings.TrimSpace(d.screen()))
	}
}

func faultsPFX(t *testing.T) string {
	t.Helper()
	pair := testutil.MakeCertPair(t)
	out := filepath.Join(t.TempDir(), "faults.pfx")
	if err := cert.NewDefaultEngine().ToPFX(context.Background(), pair.CertPath, pair.KeyPath, out, "secret", "", ""); err != nil {
		t.Fatalf("make pfx: %v", err)
	}
	return out
}

func TestContentViews_1_ParsedRecoversAfterPassword(t *testing.T) {
	p := faultsPFX(t)
	d := newViewDriver(t, filepath.Dir(p), false)
	d.settle(d.send(FileSelectedMsg{Path: p}))
	d.settle(d.goTo(contentPaneModeParsed)) // fails: no password yet
	d.want(!strings.Contains(d.screen(), "test.local"), "Parsed should fail before the password is known")
	d.settle(d.goTo(contentPaneModeContent))
	d.settle(d.key(tea.KeyRight)) // Details: prompts, or prompted before
	if !d.m.input.active() {
		// Today Details never prompts twice (scenario 2). Get the password in
		// the way a first visit would, so this scenario tests only Parsed.
		d.m.beginPFXPasswordPrompt(p, "")
	}
	for _, r := range "secret" {
		d.send(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	d.settle(d.key(tea.KeyEnter))
	d.want(strings.Contains(d.screen(), "test.local"), "Details should load with the right password")
	d.settle(d.goTo(contentPaneModeParsed))
	d.want(strings.Contains(d.screen(), "test.local"), "Parsed stays failed after the right password")
}

func TestContentViews_2_DetailsPromptsAgainAfterEsc(t *testing.T) {
	p := faultsPFX(t)
	d := newViewDriver(t, filepath.Dir(p), false)
	d.settle(d.send(FileSelectedMsg{Path: p}))
	d.settle(d.goTo(contentPaneModeDetails))
	d.want(d.m.input.active(), "first visit to Details should prompt")
	d.key(tea.KeyEsc)
	d.settle(d.goTo(contentPaneModeContent))
	d.settle(d.goTo(contentPaneModeDetails))
	d.want(d.m.input.active(), "Details does not prompt again after Esc")
}

func TestContentViews_3_ModulusPicksUpLateKey(t *testing.T) {
	pair := testutil.MakeCertPair(t)
	d := newViewDriver(t, pair.Dir, false)
	key := d.settleExceptKey(d.send(FileSelectedMsg{Path: pair.CertPath}))
	d.settle(d.goTo(contentPaneModeModulus))
	d.settle(d.send(key))
	d.want(strings.Contains(d.screen(), "Auto-matched key"), "Modulus loaded before the key match never shows the comparison")
}

func TestContentViews_4_LateModulusDoesNotOverwrite(t *testing.T) {
	pair := testutil.MakeCertPair(t)
	d := newViewDriver(t, pair.Dir, false)
	key := d.settleExceptKey(d.send(FileSelectedMsg{Path: pair.CertPath}))
	late := d.goTo(contentPaneModeModulus) // started without the key, still running
	d.settle(d.send(key))
	d.settle(late)
	d.want(strings.Contains(d.screen(), "Auto-matched key"), "a modulus result started before the key match wins")
}

func TestContentViews_5_BackgroundLoadLeavesVisibleViewLoading(t *testing.T) {
	a, b := testutil.MakeCertPair(t), testutil.MakeCertPair(t)
	d := newViewDriver(t, a.Dir, true)
	d.settle(d.send(FileSelectedMsg{Path: a.CertPath}))
	old := d.m.contentPane.CopyText()
	out := d.send(FileSelectedMsg{Path: b.CertPath})
	d.settle(out[1:]) // out[0] is the file's own content, still being read
	d.want(!d.m.contentPane.CanCopy() || d.m.contentPane.CopyText() != old, "Content offers the previous file's text for copying")
	d.settle(out[:1])
	d.want(d.m.contentPane.CanCopy() && d.m.contentPane.CopyText() != old, "Content should show the new file")
}

func TestContentViews_6_LeavingALoadingViewShowsTheNext(t *testing.T) {
	pair := testutil.MakeCertPair(t)
	d := newViewDriver(t, pair.Dir, true)
	d.settle(d.send(FileSelectedMsg{Path: pair.CertPath}))
	_ = d.goTo(contentPaneModeModulus) // still running
	d.settle(d.key(tea.KeyRight))      // One Line was loaded on selection
	d.want(!strings.Contains(d.screen(), "Loading..."), "a loaded view shows Loading... because the one before it is still running")
}

func (d *viewDriver) enterPassword(pw string) []tea.Msg {
	for _, r := range pw {
		d.send(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	return d.key(tea.KeyEnter)
}

func TestContentViews_7_LateParsedFailureDoesNotOverwrite(t *testing.T) {
	p := faultsPFX(t)
	d := newViewDriver(t, filepath.Dir(p), false)
	d.settle(d.send(FileSelectedMsg{Path: p}))
	d.settle(d.key(tea.KeyLeft)) // Base64
	d.settle(d.key(tea.KeyLeft)) // One Line
	late := d.key(tea.KeyLeft)   // Parsed, without a password, still running
	d.settle(d.key(tea.KeyLeft)) // Details: prompts
	d.settle(d.enterPassword("secret"))
	d.settle(d.goTo(contentPaneModeParsed))
	d.settle(late)
	d.want(strings.Contains(d.screen(), "test.local"), "a Parsed failure from before the password wins")
}

func TestContentViews_8_LateDetailsFailureDoesNotPrompt(t *testing.T) {
	p := faultsPFX(t)
	d := newViewDriver(t, filepath.Dir(p), false)
	d.settle(d.send(FileSelectedMsg{Path: p}))
	first := d.key(tea.KeyRight) // Details, still running
	d.key(tea.KeyLeft)
	second := d.key(tea.KeyRight) // back again: today this starts a second load
	if len(second) == 0 {
		first, second = nil, first // the first load is still the only one
	}
	d.settle(second)
	loaded := d.enterPassword("secret")
	d.settle(first) // arrives while the load with the password is running
	d.want(!d.m.input.active(), "asks for the password again although the right one was given")
	d.m.input.reset()
	d.settle(loaded)
	d.want(strings.Contains(d.screen(), "test.local"), "Details should load with the right password")
}

// Needs -race to report anything.
func TestContentViews_9_LoadersDoNotShareThePasswordMap(t *testing.T) {
	p := faultsPFX(t)
	d := newViewDriver(t, filepath.Dir(p), false)
	d.settle(d.send(FileSelectedMsg{Path: p}))
	next, cmd := d.m.Update(tea.KeyMsg{Type: tea.KeyRight})
	d.m = next.(Model)
	done := make(chan struct{})
	go func() { defer close(done); cmd() }()
	d.m.beginPFXPasswordPrompt(p, "")
	d.enterPassword("secret")
	<-done
}

// hold splits off the messages of one type, undelivered.
func hold[T tea.Msg](msgs []tea.Msg) (held []T, rest []tea.Msg) {
	for _, msg := range msgs {
		if h, ok := msg.(T); ok {
			held = append(held, h)
		} else {
			rest = append(rest, msg)
		}
	}
	return held, rest
}

func TestContentViews_10_LateSummaryFailureDoesNotOverwrite(t *testing.T) {
	p := faultsPFX(t)
	d := newViewDriver(t, filepath.Dir(p), false)
	late, rest := hold[CertSummaryMsg](d.send(FileSelectedMsg{Path: p})) // loaded with no password, still running
	d.settle(rest)
	d.settle(d.goTo(contentPaneModeDetails))
	for _, r := range "secret" {
		d.send(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	d.settle(d.key(tea.KeyEnter))
	if d.m.infoPane.inlineErrText != "" || d.m.infoPane.summary == nil {
		t.Fatalf("summary should load with the right password, got error %q", d.m.infoPane.inlineErrText)
	}
	if len(late) != 1 || late[0].Err == nil {
		t.Fatalf("expected one failed summary from before the password, got %+v", late)
	}
	d.settle([]tea.Msg{late[0]})
	if d.m.infoPane.inlineErrText != "" {
		t.Errorf("FAULT: a summary failure from before the password replaced the good summary: %q", d.m.infoPane.inlineErrText)
	}
}

func TestContentViews_11_KeySearchFromAnEarlierSelectionDoesNotClearTheMatch(t *testing.T) {
	a, b := testutil.MakeCertPair(t), testutil.MakeCertPair(t)
	d := newViewDriver(t, a.Dir, false)
	first := d.settleExceptKey(d.send(FileSelectedMsg{Path: a.CertPath})) // the search of the first selection
	d.settle(d.send(FileSelectedMsg{Path: b.CertPath}))
	d.settle(d.send(FileSelectedMsg{Path: a.CertPath}))
	if d.m.autoMatchedKeyPath == "" {
		t.Fatal("the second selection of the certificate should match its key")
	}
	// The first search was cancelled when the file changed; its failure arrives last.
	first.KeyPath, first.Err = "", context.Canceled
	d.settle([]tea.Msg{first})
	if d.m.autoMatchedKeyPath == "" {
		t.Error("FAULT: a cancelled search from an earlier selection cleared the current key match")
	}
	d.settle(d.goTo(contentPaneModeModulus))
	d.want(strings.Contains(d.screen(), "Auto-matched key"), "Modulus lost the comparison with the matched key")
}

func TestContentViews_12_PasswordForAnotherFileLeavesTheSelectedOneAlone(t *testing.T) {
	p, pair := faultsPFX(t), testutil.MakeCertPair(t)
	d := newViewDriver(t, filepath.Dir(p), true)
	d.settle(d.send(FileSelectedMsg{Path: p}))
	d.settle(d.goTo(contentPaneModeDetails))
	if !d.m.input.active() {
		t.Fatal("Details of a PFX should prompt")
	}
	d.settle(d.send(FileSelectedMsg{Path: pair.CertPath}))
	details := func() string { return d.m.contentPane.views[contentPaneModeDetails].body.text }
	before := details()
	d.settle(d.enterPassword("secret"))
	d.want(before != "" && details() == before, "the first file's Details replaced the second's")

	d.settle(d.send(FileSelectedMsg{Path: p}))
	d.settle(d.goTo(contentPaneModeDetails))
	d.want(strings.Contains(d.screen(), "test.local"), "the password entered for the first file was not kept")
}

func TestContentViews_13_ACheckOfAnotherFileIsNotShownUnderTheSelectedOne(t *testing.T) {
	a, b := testutil.MakeCertPair(t), testutil.MakeCertPair(t)
	for name, start := range map[string]func(Model) (tea.Model, tea.Cmd){
		"expiry": func(m Model) (tea.Model, tea.Cmd) { return m.processInputResult("expiry-days", "30") },
		"verify": func(m Model) (tea.Model, tea.Cmd) { return m.processInputResult("verify", a.CertPath) },
		"match": func(m Model) (tea.Model, tea.Cmd) {
			m.input.context = map[string]string{"key": a.KeyPath}
			return m.processInputResult("match-exec", "")
		},
	} {
		d := newViewDriver(t, a.Dir, false)
		d.settle(d.send(FileSelectedMsg{Path: a.CertPath}))
		_, cmd := start(d.m)
		result := runCmds(cmd)
		d.settle(result)
		if d.m.statusMsg == "" || d.m.contentPane.lastActionText == "" {
			t.Fatalf("%s: the result of the selected file's check should show", name)
		}

		for _, next := range []string{b.CertPath, a.CertPath} { // another file, then a later selection of the first
			d.settle(d.send(FileSelectedMsg{Path: next}))
			status, action := d.m.statusMsg, d.m.contentPane.lastActionText
			d.settle(result)
			if d.m.statusMsg != status || d.m.contentPane.lastActionText != action {
				t.Errorf("FAULT: %s of an earlier selection shown under %s: %q", name, next, d.m.statusMsg)
			}
		}
	}
}
