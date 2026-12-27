package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/nickromney/certconv/internal/cert"
	"github.com/nickromney/certconv/internal/safetext"
)

type pickerEntry struct {
	name  string
	path  string
	isDir bool
}

// fzfPanel is an in-app floating picker with basic fzf-like filtering.
// It behaves as a directory browser: Enter opens directories, or selects files.
type fzfPanel struct {
	visible bool
	rootDir string
	query   string
	all     []pickerEntry
	filter  []pickerEntry
	cursor  int
	offset  int
	errText string
}

func newFZFPanel() fzfPanel {
	return fzfPanel{}
}

func (p *fzfPanel) Open(rootDir string) {
	p.visible = true
	p.openDir(rootDir)
}

func (p *fzfPanel) Hide() {
	p.visible = false
}

func (p *fzfPanel) openDir(rootDir string) {
	rootDir = strings.TrimSpace(rootDir)
	if rootDir == "" {
		rootDir = "."
	}
	if abs, err := filepath.Abs(rootDir); err == nil {
		rootDir = abs
	}

	p.rootDir = rootDir
	p.query = ""
	p.cursor = 0
	p.offset = 0
	p.errText = ""
	p.all = nil
	p.filter = nil

	entries, err := listPickerEntries(rootDir)
	if err != nil {
		p.errText = err.Error()
	}
	p.all = entries
	p.applyFilter()
}

func (p *fzfPanel) goParent() {
	if strings.TrimSpace(p.rootDir) == "" {
		return
	}
	parent := filepath.Dir(p.rootDir)
	if parent == p.rootDir {
		return
	}
	p.openDir(parent)
}

func (p *fzfPanel) applyFilter() {
	q := strings.ToLower(strings.TrimSpace(p.query))
	p.filter = p.filter[:0]

	if q == "" {
		p.filter = append(p.filter, p.all...)
	} else {
		for _, e := range p.all {
			// Always keep the parent entry visible so the user can navigate
			// up without having to clear the query first.
			if e.name == "../" {
				p.filter = append(p.filter, e)
				continue
			}
			if strings.Contains(strings.ToLower(e.name), q) || strings.Contains(strings.ToLower(e.path), q) {
				p.filter = append(p.filter, e)
			}
		}
	}

	if len(p.filter) == 0 {
		p.cursor = 0
		p.offset = 0
		return
	}

	// When a query is active, the pinned ../ entry is at index 0 but should
	// not be the default cursor target — skip to the first file match so
	// pressing Enter immediately selects a file rather than navigating up.
	firstSelectable := 0
	if q != "" && len(p.filter) > 0 && p.filter[0].name == "../" {
		firstSelectable = 1
	}
	if p.cursor < firstSelectable {
		p.cursor = firstSelectable
	}
	if p.cursor >= len(p.filter) {
		p.cursor = len(p.filter) - 1
	}
	if p.cursor < 0 {
		p.cursor = 0
	}
	if p.offset > p.cursor {
		p.offset = p.cursor
	}
	if p.offset < 0 {
		p.offset = 0
	}
}

func (p *fzfPanel) ensureVisible(listHeight int) {
	if listHeight < 1 {
		listHeight = 1
	}
	if p.cursor < p.offset {
		p.offset = p.cursor
	}
	if p.cursor >= p.offset+listHeight {
		p.offset = p.cursor - listHeight + 1
	}
	if p.offset < 0 {
		p.offset = 0
	}
}

func (p *fzfPanel) Update(msg tea.KeyMsg, listHeight int) tea.Cmd {
	if !p.visible {
		return nil
	}

	key := msg.String()
	if p.moveCursor(key, listHeight) {
		return nil
	}
	switch key {
	case "esc":
		p.Hide()
		return nil
	case "backspace", "ctrl+h":
		p.backspace()
		return nil
	case "ctrl+u":
		p.setQuery("")
		return nil
	case "enter", "right", "l":
		return p.openCurrent()
	}

	if msg.Type == tea.KeyRunes && len(msg.Runes) > 0 {
		p.setQuery(p.query + string(msg.Runes))
	}
	return nil
}

// moveCursor moves the cursor for a movement key, and reports whether key is one.
func (p *fzfPanel) moveCursor(key string, listHeight int) bool {
	last := len(p.filter) - 1
	page := max(1, listHeight)

	switch key {
	case "up", "k", "ctrl+p":
		if p.cursor <= 0 {
			return true
		}
		p.cursor--
	case "down", "j", "ctrl+n":
		if p.cursor >= last {
			return true
		}
		p.cursor++
	case "pgup":
		p.cursor = max(0, p.cursor-page)
	case "pgdown":
		p.cursor = min(last, p.cursor+page)
	case "g":
		p.cursor = 0
	case "G":
		p.cursor = max(0, last)
	default:
		return false
	}
	p.ensureVisible(listHeight)
	return true
}

func (p *fzfPanel) setQuery(query string) {
	p.query = query
	p.cursor = 0
	p.offset = 0
	p.applyFilter()
}

// backspace removes the query's last character, or goes up when there is none.
func (p *fzfPanel) backspace() {
	if p.query == "" {
		p.goParent()
		return
	}
	r := []rune(p.query)
	p.setQuery(string(r[:len(r)-1]))
}

// openCurrent opens the directory under the cursor, or selects the file and closes.
func (p *fzfPanel) openCurrent() tea.Cmd {
	if p.cursor < 0 || p.cursor >= len(p.filter) {
		return nil
	}
	selected := p.filter[p.cursor]
	if selected.isDir {
		p.openDir(selected.path)
		return nil
	}
	p.Hide()
	return func() tea.Msg {
		return FileSelectedMsg{Path: selected.path}
	}
}

// fileCount returns the number of file entries (non-directory) in the full
// list and in the current filtered view.
func (p fzfPanel) fileCount() (filtered, total int) {
	for _, e := range p.all {
		if !e.isDir {
			total++
		}
	}
	for _, e := range p.filter {
		if !e.isDir {
			filtered++
		}
	}
	return
}

func (p fzfPanel) View(totalW, _ int, listHeight int) string {
	if !p.visible {
		return ""
	}
	if listHeight < 1 {
		listHeight = 1
	}

	panelW := max(56, (totalW*3)/4)
	panelW = min(panelW, max(24, totalW-4))
	if panelW > totalW {
		panelW = totalW
	}
	innerW := max(0, panelW-4)

	var lines []string
	lines = append(lines, paneHeaderActiveStyle.Render(" File Picker "))
	lines = append(lines, lipgloss.NewStyle().Foreground(paneDimColor).Render(fitTail(safetext.Line(p.rootDir), innerW)))
	lines = append(lines, "")
	queryPrefix := "Query: "
	queryCursor := "▌"
	queryPrefixRendered := lipgloss.NewStyle().Foreground(activeBorder).Bold(true).Render(queryPrefix)
	queryTextRendered := lipgloss.NewStyle().Foreground(paneTextColor)
	queryCursorRendered := lipgloss.NewStyle().Foreground(activeBorder).Render(queryCursor)
	queryMax := max(0, innerW-lipgloss.Width(queryPrefix)-lipgloss.Width(queryCursor))
	countRendered := ""
	if strings.TrimSpace(p.query) != "" {
		filtered, total := p.fileCount()
		count := fmt.Sprintf("%d / %d", filtered, total)
		countWidth := lipgloss.Width(count)
		if queryMax > countWidth+2 {
			queryMax -= countWidth + 2
			countRendered = lipgloss.NewStyle().Foreground(paneDimColor).Render(count)
		}
	}
	queryLine := queryPrefixRendered +
		queryTextRendered.Render(fitTail(safetext.Line(p.query), queryMax)) +
		queryCursorRendered
	if countRendered != "" {
		gap := innerW - lipgloss.Width(queryLine) - lipgloss.Width(countRendered)
		if gap > 0 {
			queryLine += strings.Repeat(" ", gap) + countRendered
		}
	}
	lines = append(lines, queryLine)
	lines = append(lines, "")

	if strings.TrimSpace(p.errText) != "" {
		lines = append(lines, errorStyle.Render(truncateEndWidth("Error: "+safetext.Line(p.errText), innerW)))
		lines = append(lines, "")
	}

	if len(p.filter) == 0 {
		lines = append(lines, lipgloss.NewStyle().Foreground(paneDimColor).Render("No matches"))
	} else {
		start := p.offset
		end := min(len(p.filter), start+listHeight)
		for i := start; i < end; i++ {
			e := p.filter[i]
			row := fitTail(safetext.Line(e.name), innerW-2)
			if i == p.cursor {
				row = lipgloss.NewStyle().
					Foreground(bgColor).
					Background(activeBorder).
					Bold(true).
					Width(innerW).
					Render(" " + row)
			} else {
				style := lipgloss.NewStyle().Foreground(paneTextColor).Width(innerW)
				if e.isDir {
					style = style.Foreground(accentColor)
				}
				row = style.Render(" " + row)
			}
			lines = append(lines, row)
		}
		for i := end - start; i < listHeight; i++ {
			lines = append(lines, lipgloss.NewStyle().Width(innerW).Render(""))
		}
	}

	lines = append(lines, "")
	lines = append(lines, lipgloss.NewStyle().Foreground(paneDimColor).Render(truncateEndWidth("Enter selects • Backspace goes up • Ctrl+u clears • Esc closes", innerW)))
	content := lipgloss.JoinVertical(lipgloss.Left, lines...)

	return lipgloss.NewStyle().
		Width(panelW).
		BorderStyle(lipgloss.RoundedBorder()).
		BorderForeground(activeBorder).
		Padding(1, 1).
		Render(content)
}

func fitTail(s string, width int) string {
	if width <= 0 {
		return ""
	}
	if lipgloss.Width(s) <= width {
		return s
	}
	r := []rune(s)
	if len(r) <= 1 {
		return s
	}
	for len(r) > 1 && lipgloss.Width("..."+string(r)) > width {
		r = r[1:]
	}
	return "..." + string(r)
}

func listPickerEntries(root string) ([]pickerEntry, error) {
	root = strings.TrimSpace(root)
	if root == "" {
		root = "."
	}

	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, nil
	}

	var out []pickerEntry
	parent := filepath.Dir(root)
	if parent != root {
		out = append(out, pickerEntry{name: "../", path: parent, isDir: true})
	}

	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}

	var dirs, files []pickerEntry
	for _, e := range entries {
		name := e.Name()
		path := filepath.Join(root, name)
		if e.IsDir() {
			dirs = append(dirs, pickerEntry{name: name + "/", path: path, isDir: true})
			// Also surface cert files one level inside each subdirectory so
			// they are discoverable without having to navigate in.
			if subFiles, err := certFilesInDir(path, name+"/"); err == nil {
				files = append(files, subFiles...)
			}
			continue
		}
		if cert.IsCertLikeName(name) {
			files = append(files, pickerEntry{name: name, path: path, isDir: false})
		}
	}

	sort.Slice(dirs, func(i, j int) bool { return dirs[i].name < dirs[j].name })
	sort.Slice(files, func(i, j int) bool { return files[i].name < files[j].name })

	out = append(out, dirs...)
	out = append(out, files...)
	return out, nil
}

// certFilesInDir returns cert files directly inside dir, with names prefixed
// by prefix (e.g. "certs/") so they are identifiable in the flat list.
func certFilesInDir(dir, prefix string) ([]pickerEntry, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []pickerEntry
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if cert.IsCertLikeName(name) {
			out = append(out, pickerEntry{
				name:  prefix + name,
				path:  filepath.Join(dir, name),
				isDir: false,
			})
		}
	}
	return out, nil
}

func systemRootDir() string {
	wd, err := os.Getwd()
	if err != nil {
		return string(filepath.Separator)
	}
	vol := filepath.VolumeName(wd)
	if vol != "" {
		return vol + string(filepath.Separator)
	}
	return string(filepath.Separator)
}
