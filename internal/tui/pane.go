package tui

import (
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
)

// PaneID identifies which pane is focused.
type PaneID int

const (
	PaneFiles PaneID = iota
	PaneInfo
	PaneContent
	paneCount // sentinel for wrapping
)

func (p PaneID) Next() PaneID {
	return (p + 1) % paneCount
}

func (p PaneID) Prev() PaneID {
	return (p - 1 + paneCount) % paneCount
}

func (p PaneID) String() string {
	switch p {
	case PaneFiles:
		return "Files"
	case PaneInfo:
		return "Info"
	case PaneContent:
		return "Content"
	default:
		return "?"
	}
}

// updateScroll applies the scrolling keys shared by the viewport-backed panes.
func updateScroll(vp *viewport.Model, msg tea.Msg) tea.Cmd {
	if key, ok := msg.(tea.KeyMsg); ok {
		switch key.String() {
		case "j", "down":
			vp.ScrollDown(1)
			return nil
		case "k", "up":
			vp.ScrollUp(1)
			return nil
		case "ctrl+d":
			vp.HalfPageDown()
			return nil
		case "ctrl+u":
			vp.HalfPageUp()
			return nil
		case "pgdown":
			vp.PageDown()
			return nil
		case "pgup":
			vp.PageUp()
			return nil
		case "G":
			vp.GotoBottom()
			return nil
		case "g":
			vp.GotoTop()
			return nil
		}
	}
	var cmd tea.Cmd
	*vp, cmd = vp.Update(msg)
	return cmd
}
