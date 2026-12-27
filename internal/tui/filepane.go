package tui

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/nickromney/certconv/internal/cert"
	"github.com/nickromney/certconv/internal/safetext"
)

// fileEntry represents a single file/directory in the listing.
type fileEntry struct {
	name  string
	path  string
	isDir bool
}

// filePane is a simple file browser (we roll our own for better control than bubbles/filepicker).
type filePane struct {
	entries  []fileEntry
	cursor   int
	dir      string
	showAll  bool
	width    int
	height   int
	offset   int // scroll offset
	selected string
}

func newFilePane(startDir string, showAll ...bool) filePane {
	fp := filePane{dir: startDir}
	if len(showAll) > 0 {
		fp.showAll = showAll[0]
	}
	fp.loadDir()
	return fp
}

func (fp *filePane) loadDir() {
	fp.entries = nil
	fp.cursor = 0
	fp.offset = 0
	fp.selected = ""

	entries, err := os.ReadDir(fp.dir)
	if err != nil {
		return
	}

	// Parent directory — use filepath.Dir equality check instead of
	// hardcoded "/" so this works on Windows volume roots (e.g. "C:\").
	parent := filepath.Dir(fp.dir)
	if parent != fp.dir {
		parentName := ".."
		if filepath.Dir(parent) == parent {
			parentName = "../ (root)"
		}
		fp.entries = append(fp.entries, fileEntry{
			name:  parentName,
			path:  parent,
			isDir: true,
		})
	}

	var dirs, files []fileEntry
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") && !fp.showAll {
			continue // skip hidden files/dirs unless show-all mode is enabled
		}
		path := filepath.Join(fp.dir, e.Name())
		if e.IsDir() {
			dirs = append(dirs, fileEntry{name: e.Name() + "/", path: path, isDir: true})
		} else {
			if !fp.showAll && !cert.IsCertLikeName(e.Name()) {
				continue
			}
			files = append(files, fileEntry{name: e.Name(), path: path, isDir: false})
		}
	}

	sort.Slice(dirs, func(i, j int) bool { return dirs[i].name < dirs[j].name })
	sort.Slice(files, func(i, j int) bool { return files[i].name < files[j].name })

	fp.entries = append(fp.entries, dirs...)
	fp.entries = append(fp.entries, files...)
}

func (fp *filePane) ToggleShowAll() bool {
	fp.showAll = !fp.showAll
	fp.loadDir()
	return fp.showAll
}

func (fp *filePane) CurrentFilePath() string {
	if fp.cursor < 0 || fp.cursor >= len(fp.entries) {
		return ""
	}
	entry := fp.entries[fp.cursor]
	if entry.isDir {
		return ""
	}
	return entry.path
}

// CurrentEntryPath returns the absolute path for the currently highlighted entry.
// Unlike CurrentFilePath, this includes directories.
func (fp *filePane) CurrentEntryPath() string {
	if fp.cursor < 0 || fp.cursor >= len(fp.entries) {
		return ""
	}
	return fp.entries[fp.cursor].path
}

func (fp *filePane) Update(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		return fp.updateKey(msg.String())
	case RefreshFilesMsg:
		fp.loadDir()
	}
	return nil
}

func (fp *filePane) updateKey(key string) tea.Cmd {
	switch key {
	case "enter", "l", "right":
		return fp.openCurrent()
	case "h", "left":
		fp.goParent()
		return nil
	}
	if !fp.moveCursor(key) {
		return nil
	}
	return fp.focusCurrent()
}

// moveCursor moves the cursor for a movement key, and reports whether key is one.
func (fp *filePane) moveCursor(key string) bool {
	last := len(fp.entries) - 1
	halfPage, page := max(1, fp.height/2), max(1, fp.height)

	switch key {
	case "up", "k":
		if fp.cursor <= 0 {
			return true
		}
		fp.cursor--
	case "down", "j":
		if fp.cursor >= last {
			return true
		}
		fp.cursor++
	case "ctrl+d":
		fp.cursor = min(last, fp.cursor+halfPage)
	case "ctrl+u":
		fp.cursor = max(0, fp.cursor-halfPage)
	case "pgdown":
		fp.cursor = min(last, fp.cursor+page)
	case "pgup":
		fp.cursor = max(0, fp.cursor-page)
	case "G":
		fp.cursor = max(0, last)
	case "g":
		fp.cursor = 0
	default:
		return false
	}
	fp.ensureVisible()
	return true
}

// focusCurrent announces the file under the cursor, once.
func (fp *filePane) focusCurrent() tea.Cmd {
	path := fp.CurrentFilePath()
	if path == "" || fp.selected == path {
		return nil
	}
	fp.selected = path
	return func() tea.Msg {
		return FileFocusedMsg{Path: path}
	}
}

// openCurrent enters the directory under the cursor, or selects the file.
func (fp *filePane) openCurrent() tea.Cmd {
	if len(fp.entries) == 0 {
		return nil
	}
	entry := fp.entries[fp.cursor]
	if entry.isDir {
		fp.dir = entry.path
		fp.loadDir()
		return nil
	}
	fp.selected = entry.path
	return func() tea.Msg {
		return FileSelectedMsg{Path: entry.path}
	}
}

func (fp *filePane) goParent() {
	parent := filepath.Dir(fp.dir)
	if parent != fp.dir {
		fp.dir = parent
		fp.loadDir()
	}
}

// SelectFile updates the file pane to show and focus the given file, switching
// directories if needed. This is useful for external pickers (e.g. fzf).
func (fp *filePane) SelectFile(path string) {
	if path == "" {
		return
	}
	dir := filepath.Dir(path)
	if dir != fp.dir {
		fp.dir = dir
		fp.loadDir()
	}

	fp.selected = path
	for i, e := range fp.entries {
		if e.path == path {
			fp.cursor = i
			fp.ensureVisible()
			return
		}
	}
}

func (fp *filePane) ensureVisible() {
	visibleHeight := fp.height
	if visibleHeight < 1 {
		visibleHeight = 1
	}
	if fp.cursor < fp.offset {
		fp.offset = fp.cursor
	}
	if fp.cursor >= fp.offset+visibleHeight {
		fp.offset = fp.cursor - visibleHeight + 1
	}
}

func (fp *filePane) View(focused bool) string {
	visibleHeight := fp.height
	if visibleHeight < 1 {
		visibleHeight = 1
	}

	var lines []string
	end := fp.offset + visibleHeight
	if end > len(fp.entries) {
		end = len(fp.entries)
	}

	for i := fp.offset; i < end; i++ {
		entry := fp.entries[i]
		line := safetext.Line(entry.name)

		// Keep some room for cursor marker/padding.
		if fp.width > 6 {
			line = truncateEndWidth(line, fp.width-4)
		}

		if i == fp.cursor {
			if focused {
				line = lipgloss.NewStyle().
					Foreground(bgColor).
					Background(accentColor).
					Bold(true).
					Width(fp.width).
					Render(line)
			} else {
				line = lipgloss.NewStyle().
					Foreground(paneTextColor).
					Bold(true).
					Width(fp.width).
					Render("> " + line)
			}
		} else if entry.isDir {
			line = lipgloss.NewStyle().Foreground(accentColor).Width(fp.width).Render("  " + line)
		} else {
			line = lipgloss.NewStyle().Foreground(paneTextColor).Width(fp.width).Render("  " + line)
		}

		lines = append(lines, line)
	}

	// Pad to fill height
	for len(lines) < visibleHeight {
		lines = append(lines, "")
	}

	content := lipgloss.JoinVertical(lipgloss.Left, lines...)
	return lipgloss.NewStyle().Width(fp.width).Height(fp.height).Render(content)
}
