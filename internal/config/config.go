package config

import (
	"bufio"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config is intentionally small and flat. It's a TUI-focused config for now.
//
// File location: ~/.config/certconv/config.yml (or $XDG_CONFIG_HOME/certconv/config.yml)
type Config struct {
	CertsDir         string
	LocalCADirs      []string // extra directories for "local-ca" command
	AutoMatchKey     bool
	EagerViews       bool
	OneLineWrapWidth int
	FilePaneWidthPct int
	SummaryPanePct   int
	Theme            string // "default", "github-dark", "github-dark-high-contrast", "terminal"
	FocusIndicator   string // "color", "marker", "both"
	Keys             KeysConfig
}

type KeysConfig struct {
	NextView          string
	PrevView          string
	Copy              string
	ResizeFileLess    string
	ResizeFileMore    string
	ResizeSummaryLess string
	ResizeSummaryMore string
}

func Default() Config {
	return Config{
		AutoMatchKey:     true,
		EagerViews:       true,
		OneLineWrapWidth: 64,
		FilePaneWidthPct: 28,
		SummaryPanePct:   38,
		FocusIndicator:   "color",
		Keys: KeysConfig{
			NextView:          "n",
			PrevView:          "p",
			Copy:              "c",
			ResizeFileLess:    "[",
			ResizeFileMore:    "]",
			ResizeSummaryLess: "-",
			ResizeSummaryMore: "=",
		},
	}
}

func Path() (string, error) {
	base := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME"))
	if base == "" {
		// os.UserConfigDir returns the platform-appropriate config directory:
		// ~/.config on Linux, ~/Library/Application Support on macOS,
		// %AppData% on Windows.
		dir, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		base = dir
	}
	return filepath.Join(base, "certconv", "config.yml"), nil
}

// Load reads config.yml if present. If missing, returns Default() with nil error.
func Load() (Config, error) {
	cfg := Default()

	path, err := Path()
	if err != nil {
		return cfg, err
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, err
	}

	parsed, err := parseYAMLSubset(data)
	if err != nil {
		return cfg, fmt.Errorf("parse %s: %w", path, err)
	}
	return parsed, nil
}

// setting stores one value from the file. An empty string, or 0 for a number,
// means the default.
type setting func(cfg *Config, name, value string) error

// settings has a row for each top-level key.
var settings = map[string]setting{
	"certs_dir":               text(func(c *Config) *string { return &c.CertsDir }),
	"theme":                   text(func(c *Config) *string { return &c.Theme }),
	"focus_indicator":         text(func(c *Config) *string { return &c.FocusIndicator }),
	"auto_match_key":          boolean(func(c *Config) *bool { return &c.AutoMatchKey }),
	"eager_views":             boolean(func(c *Config) *bool { return &c.EagerViews }),
	"one_line_wrap_width":     number(0, math.MaxInt, "a non-negative int", func(c *Config) *int { return &c.OneLineWrapWidth }),
	"file_pane_width_pct":     number(5, 95, "int 5..95", func(c *Config) *int { return &c.FilePaneWidthPct }),
	"summary_pane_height_pct": number(5, 95, "int 5..95", func(c *Config) *int { return &c.SummaryPanePct }),
	"local_ca_dirs": func(c *Config, _, value string) error { // comma-separated
		for _, dir := range strings.Split(value, ",") {
			if dir = strings.TrimSpace(dir); dir != "" {
				c.LocalCADirs = append(c.LocalCADirs, dir)
			}
		}
		return nil
	},
}

// keySettings has a row for each key of the "keys:" map.
var keySettings = map[string]setting{
	"next_view":           text(func(c *Config) *string { return &c.Keys.NextView }),
	"prev_view":           text(func(c *Config) *string { return &c.Keys.PrevView }),
	"copy":                text(func(c *Config) *string { return &c.Keys.Copy }),
	"resize_file_less":    text(func(c *Config) *string { return &c.Keys.ResizeFileLess }),
	"resize_file_more":    text(func(c *Config) *string { return &c.Keys.ResizeFileMore }),
	"resize_summary_less": text(func(c *Config) *string { return &c.Keys.ResizeSummaryLess }),
	"resize_summary_more": text(func(c *Config) *string { return &c.Keys.ResizeSummaryMore }),
}

func text(field func(*Config) *string) setting {
	return func(cfg *Config, _, value string) error {
		if value == "" {
			def := Default()
			value = *field(&def)
		}
		*field(cfg) = value
		return nil
	}
}

func boolean(field func(*Config) *bool) setting {
	return func(cfg *Config, name, value string) error {
		b, ok := parseBool(value)
		if !ok {
			return fmt.Errorf("%s must be boolean, got %q", name, value)
		}
		*field(cfg) = b
		return nil
	}
}

func number(lo, hi int, want string, field func(*Config) *int) setting {
	return func(cfg *Config, name, value string) error {
		n, err := strconv.Atoi(value)
		if err != nil || n < lo || n > hi {
			return fmt.Errorf("%s must be %s, got %q", name, want, value)
		}
		if n == 0 {
			def := Default()
			n = *field(&def)
		}
		*field(cfg) = n
		return nil
	}
}

// parseYAMLSubset parses a very small subset of YAML over the defaults:
// - top-level `key: value`
// - one nested map: `keys:` with indented `next_view: n` etc.
// - comments with '#'
// Keys it does not know are ignored.
func parseYAMLSubset(data []byte) (Config, error) {
	cfg := Default()
	section := ""

	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}

		if countLeadingSpaces(line) == 0 {
			section = ""
			// Section headers: `keys:`
			if name, isHeader := strings.CutSuffix(trim, ":"); isHeader && !strings.Contains(name, " ") {
				section = name
				continue
			}
		}

		name, value, ok := splitKV(trim)
		if !ok {
			return cfg, fmt.Errorf("invalid line: %q", sc.Text())
		}
		known := settings
		if section == "keys" {
			known = keySettings
		}
		if set, ok := known[name]; ok {
			if err := set(&cfg, name, unquote(strings.TrimSpace(value))); err != nil {
				return cfg, err
			}
		}
	}
	return cfg, sc.Err()
}

func splitKV(s string) (key, val string, ok bool) {
	key, val, found := strings.Cut(s, ":")
	key = strings.TrimSpace(key)
	if !found || key == "" {
		return "", "", false
	}
	return key, strings.TrimSpace(val), true
}

func countLeadingSpaces(s string) int {
	return len(s) - len(strings.TrimLeft(s, " "))
}

func unquote(s string) string {
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func parseBool(s string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	default:
		return false, false
	}
}
