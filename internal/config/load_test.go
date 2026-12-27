package config_test

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/nickromney/certconv/internal/config"
)

// loadFrom writes contents as the user's config file and loads it.
func loadFrom(t *testing.T, contents string) (config.Config, error) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", home)
	dir := filepath.Join(home, "certconv")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yml"), []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
	return config.Load()
}

func TestPath_FollowsXDGConfigHomeThenThePlatformDefault(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", " /somewhere/xdg ")
	got, err := config.Path()
	if err != nil || got != filepath.Join("/somewhere/xdg", "certconv", "config.yml") {
		t.Errorf("with XDG_CONFIG_HOME: got %q, %v", got, err)
	}

	t.Setenv("XDG_CONFIG_HOME", "")
	base, err := os.UserConfigDir()
	if err != nil {
		t.Skip("no user config dir on this machine")
	}
	got, err = config.Path()
	if err != nil || got != filepath.Join(base, "certconv", "config.yml") {
		t.Errorf("without XDG_CONFIG_HOME: got %q, %v", got, err)
	}
}

func TestLoad_WithoutAFileGivesTheDefaults(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	got, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, config.Default()) {
		t.Errorf("got %+v, want the defaults", got)
	}
}

func TestLoad_AnUnreadableConfigIsAnErrorNotTheDefaults(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", home)
	// A directory where the file should be: present, but not readable as one.
	if err := os.MkdirAll(filepath.Join(home, "certconv", "config.yml"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(); err == nil {
		t.Fatal("got no error")
	}
}

func TestLoad_EverySettingOverridesItsDefault(t *testing.T) {
	got, err := loadFrom(t, `
certs_dir: /srv/certs   # trailing comment
local_ca_dirs: /a, ,/b ,
auto_match_key: off
eager_views: no
one_line_wrap_width: 100
file_pane_width_pct: 5
summary_pane_height_pct: 95
theme: github-dark
focus_indicator: marker
keys:
  next_view: l
  prev_view: h
  copy: y
  resize_file_less: <
  resize_file_more: >
  resize_summary_less: _
  resize_summary_more: +
`)
	if err != nil {
		t.Fatal(err)
	}
	want := config.Config{
		CertsDir:         "/srv/certs",
		LocalCADirs:      []string{"/a", "/b"},
		AutoMatchKey:     false,
		EagerViews:       false,
		OneLineWrapWidth: 100,
		FilePaneWidthPct: 5,
		SummaryPanePct:   95,
		Theme:            "github-dark",
		FocusIndicator:   "marker",
		Keys: config.KeysConfig{
			NextView: "l", PrevView: "h", Copy: "y",
			ResizeFileLess: "<", ResizeFileMore: ">",
			ResizeSummaryLess: "_", ResizeSummaryMore: "+",
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

// A setting the file does not mention keeps its default, one at a time.
func TestLoad_EachSettingIsIndependent(t *testing.T) {
	for line, change := range map[string]func(*config.Config){
		"certs_dir: /x":                   func(c *config.Config) { c.CertsDir = "/x" },
		"local_ca_dirs: /x":               func(c *config.Config) { c.LocalCADirs = []string{"/x"} },
		"auto_match_key: false":           func(c *config.Config) { c.AutoMatchKey = false },
		"eager_views: 0":                  func(c *config.Config) { c.EagerViews = false },
		"one_line_wrap_width: 1":          func(c *config.Config) { c.OneLineWrapWidth = 1 },
		"file_pane_width_pct: 95":         func(c *config.Config) { c.FilePaneWidthPct = 95 },
		"summary_pane_height_pct: 5":      func(c *config.Config) { c.SummaryPanePct = 5 },
		"theme:terminal":                  func(c *config.Config) { c.Theme = "terminal" },
		"focus_indicator: both":           func(c *config.Config) { c.FocusIndicator = "both" },
		"keys:\n  next_view: a":           func(c *config.Config) { c.Keys.NextView = "a" },
		"keys:\n  prev_view: a":           func(c *config.Config) { c.Keys.PrevView = "a" },
		"keys:\n  copy: a":                func(c *config.Config) { c.Keys.Copy = "a" },
		"keys:\n  resize_file_less: a":    func(c *config.Config) { c.Keys.ResizeFileLess = "a" },
		"keys:\n  resize_file_more: a":    func(c *config.Config) { c.Keys.ResizeFileMore = "a" },
		"keys:\n  resize_summary_less: a": func(c *config.Config) { c.Keys.ResizeSummaryLess = "a" },
		"keys:\n  resize_summary_more: a": func(c *config.Config) { c.Keys.ResizeSummaryMore = "a" },
		// Explicitly restating a default, an unknown key and an unknown
		// section all leave the defaults alone.
		"auto_match_key: yes\neager_views: on": func(*config.Config) {},
		"no_such_setting: 1":                   func(*config.Config) {},
		"other:\n  next_view: a":               func(*config.Config) {},
		// A zero or empty value means "not set".
		"one_line_wrap_width: 0": func(*config.Config) {},
		`theme: ""`:              func(*config.Config) {},
		// The last value counts, also when it is empty or zero.
		"theme: a\ntheme: b": func(c *config.Config) { c.Theme = "b" },
		"focus_indicator: both\nfocus_indicator: ''\nkeys:\n  copy: a\n  copy: ''": func(*config.Config) {},
		"one_line_wrap_width: 9\none_line_wrap_width: 0":                           func(*config.Config) {},
		// The keys section ends at the next unindented line.
		"keys:\n  copy: a\ntheme: terminal\ncopy: b": func(c *config.Config) {
			c.Keys.Copy = "a"
			c.Theme = "terminal"
		},
	} {
		t.Run(line, func(t *testing.T) {
			got, err := loadFrom(t, line+"\n")
			if err != nil {
				t.Fatal(err)
			}
			want := config.Default()
			change(&want)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("got  %+v\nwant %+v", got, want)
			}
		})
	}
}

func TestLoad_QuotesAreRemovedOnlyWhenTheyMatch(t *testing.T) {
	for raw, want := range map[string]string{
		`"quoted"`: "quoted",
		`'quoted'`: "quoted",
		`"a"`:      "a",
		`plain`:    "plain",
		`"open`:    `"open`,
		`close"`:   `close"`,
		`'open`:    `'open`,
		`close'`:   `close'`,
		`"mixed'`:  `"mixed'`,
		`'mixed"`:  `'mixed"`,
		`"`:        `"`,
		`'`:        `'`,
		`''`:       "",
		`a"b`:      `a"b`,
	} {
		got, err := loadFrom(t, "certs_dir: "+raw+"\n")
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if got.CertsDir != want {
			t.Errorf("%s: got %q, want %q", raw, got.CertsDir, want)
		}
	}
}

func TestLoad_RejectsValuesItCannotUse(t *testing.T) {
	for _, tc := range []struct{ contents, wantInError string }{
		{"auto_match_key: maybe", "auto_match_key must be boolean"},
		{"eager_views: 2", "eager_views must be boolean"},
		{"one_line_wrap_width: wide", "one_line_wrap_width"},
		{"one_line_wrap_width: -1", "one_line_wrap_width"},
		{"file_pane_width_pct: 4", "file_pane_width_pct"},
		{"file_pane_width_pct: 96", "file_pane_width_pct"},
		{"file_pane_width_pct: half", "file_pane_width_pct"},
		{"summary_pane_height_pct: 4", "summary_pane_height_pct"},
		{"summary_pane_height_pct: 96", "summary_pane_height_pct"},
		{"summary_pane_height_pct: half", "summary_pane_height_pct"},
		{"just some words", "invalid line"},
		{": value without a key", "invalid line"},
		{"theme: ok\n" + strings.Repeat("x", 70_000) + "\n", "token too long"},
	} {
		got, err := loadFrom(t, tc.contents+"\n")
		if err == nil {
			t.Errorf("%q: accepted as %+v", tc.contents[:min(len(tc.contents), 40)], got)
			continue
		}
		if !strings.Contains(err.Error(), tc.wantInError) || !strings.Contains(err.Error(), "config.yml") {
			t.Errorf("%q: error %q should name the file and say %q", tc.contents[:min(len(tc.contents), 40)], err, tc.wantInError)
		}
	}
}

func TestLoad_AcceptsEveryDocumentedBooleanSpelling(t *testing.T) {
	for _, word := range []string{"1", "true", "yes", "on", "TRUE", "Yes"} {
		// The default is true, so turn it off first to see it come back on.
		got, err := loadFrom(t, "auto_match_key: false\nauto_match_key: "+word+"\neager_views: "+word+"\n")
		if err != nil || !got.AutoMatchKey || !got.EagerViews {
			t.Errorf("%s: got %v/%v, %v", word, got.AutoMatchKey, got.EagerViews, err)
		}
	}
	for _, word := range []string{"0", "false", "no", "off", "OFF"} {
		got, err := loadFrom(t, "auto_match_key: "+word+"\neager_views: "+word+"\n")
		if err != nil || got.AutoMatchKey || got.EagerViews {
			t.Errorf("%s: got %v/%v, %v", word, got.AutoMatchKey, got.EagerViews, err)
		}
	}
}
