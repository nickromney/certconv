package tui

import (
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// renderGrid renders a lazygit-style 3-pane grid with shared borders:
// [1] left full-height, [2] top-right, [3] bottom-right.
//
// Dimensions:
// - total width/height are for the pane area only (status bar excluded)
// - fileW and infoH include the shared separator column/row
// - rightW = totalW - fileW + 1
// - contentH = totalH - infoH + 1
func renderGrid(
	totalW, totalH int,
	fileW, rightW, infoH, contentH int,
	leftBody, topBody, bottomBody []string,
	focused PaneID,
	focusIndicatorMode string,
	topTitle string,
	bottomTitle string,
) string {
	if totalW <= 0 || totalH <= 0 {
		return ""
	}

	leftActive := focused == PaneFiles
	topActive := focused == PaneInfo
	bottomActive := focused == PaneContent

	leftInnerW := max(0, fileW-2)
	rightInnerW := max(0, rightW-2)
	topInnerH := max(0, infoH-2)
	botInnerH := max(0, contentH-2)

	leftBody = padLines(leftBody, max(0, totalH-2), leftInnerW)
	topBody = padLines(topBody, topInnerH, rightInnerW)
	bottomBody = padLines(bottomBody, botInnerH, rightInnerW)
	leftRow := func(i int) string {
		if i < len(leftBody) {
			return leftBody[i]
		}
		return strings.Repeat(" ", leftInnerW)
	}

	leftLabel := fmt.Sprintf("%s-%s-", paneLabel(1, leftActive, focusIndicatorMode), "Files")
	topLabel := fmt.Sprintf("%s-%s-", paneLabel(2, topActive, focusIndicatorMode), topTitle)
	botLabel := fmt.Sprintf("%s-%s-", paneLabel(3, bottomActive, focusIndicatorMode), bottomTitle)

	// Shared edges belong to the focused pane: a corner/separator is active
	// if any pane whose perimeter includes that edge is focused.
	b := gridBorder{useColor: focusIndicatorUsesColor(focusIndicatorMode)}
	var out []string
	add := func(parts ...string) {
		out = append(out, padWidth(strings.Join(parts, ""), totalW))
	}

	add(b.edge("┌", leftActive),
		b.labelled(leftLabel, leftInnerW, leftActive, leftActive),
		b.edge("┬", leftActive, topActive),
		b.labelled(topLabel, rightInnerW, topActive, topActive),
		b.edge("┐", topActive))

	for i, row := range topBody {
		add(b.edge("│", leftActive), leftRow(i), b.edge("│", leftActive, topActive), row, b.edge("│", topActive))
	}

	// The bottom pane's top border, which the left pane's body runs past.
	add(b.edge("│", leftActive),
		leftRow(topInnerH),
		b.edge("├", leftActive, topActive, bottomActive),
		b.labelled(botLabel, rightInnerW, bottomActive, topActive, bottomActive),
		b.edge("┤", topActive, bottomActive))

	for i, row := range bottomBody {
		add(b.edge("│", leftActive), leftRow(topInnerH+1+i), b.edge("│", leftActive, bottomActive), row, b.edge("│", bottomActive))
	}

	add(b.edge("└", leftActive),
		b.edge(strings.Repeat("─", leftInnerW), leftActive),
		b.edge("┴", leftActive, bottomActive),
		b.edge(strings.Repeat("─", rightInnerW), bottomActive),
		b.edge("┘", bottomActive))

	return strings.Join(padExact(out, totalH), "\n")
}

// gridBorder draws the lines and labels between panes.
//
// Active pane borders are bold and use the same color as pane text for
// accessibility (color alone is not sufficient for color-blind users; bold
// provides a weight cue, and matching text color ensures the focused pane reads
// as a unified block).
type gridBorder struct {
	useColor bool
}

// edge draws part of a border shared by panes, given which of them are focused.
func (b gridBorder) edge(line string, focused ...bool) string {
	if b.useColor && slices.Contains(focused, true) {
		return paneBorderActiveStyle.Render(line)
	}
	return paneBorderInactiveStyle.Render(line)
}

// labelled draws a pane's top border, width columns wide: its label, then a line
// shared by the panes that lineFocused describes.
func (b gridBorder) labelled(label string, width int, labelFocused bool, lineFocused ...bool) string {
	style := paneHeaderInactiveStyle
	if b.useColor && labelFocused {
		style = paneHeaderActiveStyle
	}
	label = fitLabelRaw(label, width)
	line := strings.Repeat("─", max(0, width-lipgloss.Width(label)))
	return style.Render(label) + b.edge(line, lineFocused...)
}

func focusIndicatorUsesColor(mode string) bool {
	switch mode {
	case "marker":
		return false
	default:
		return true
	}
}

func paneLabel(id int, active bool, mode string) string {
	switch mode {
	case "marker", "both":
		marker := " "
		if active {
			marker = "*"
		}
		return fmt.Sprintf("[%d%s]", id, marker)
	default:
		return fmt.Sprintf("[%d]", id)
	}
}

func fitLabelRaw(label string, innerW int) string {
	if innerW <= 0 {
		return ""
	}
	if lipgloss.Width(label) <= innerW {
		return label
	}
	r := []rune(label)
	for len(r) > 0 && lipgloss.Width(string(r)) > innerW {
		r = r[:len(r)-1]
	}
	return string(r)
}

func padLines(lines []string, height int, width int) []string {
	lines = padExact(lines, height)
	out := make([]string, 0, height)
	for _, l := range lines {
		out = append(out, padWidth(l, width))
	}
	return out
}

func padExact(lines []string, height int) []string {
	if height < 0 {
		height = 0
	}
	if len(lines) > height {
		return lines[:height]
	}
	for len(lines) < height {
		lines = append(lines, "")
	}
	return lines
}

func padWidth(s string, width int) string {
	if width <= 0 {
		return ""
	}
	// lipgloss safely handles ANSI when constraining widths.
	return lipgloss.NewStyle().Width(width).MaxWidth(width).Render(s)
}
