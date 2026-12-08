package tui

import (
	"github.com/charmbracelet/lipgloss"
	"github.com/nickromney/certconv/internal/cert"
)

// renderValidityNote styles a note. The text carries the meaning on its own;
// colour only reinforces it.
func renderValidityNote(n cert.ValidityNote) string {
	color := warningColor
	if n.Invalid {
		color = errorColor
	}
	return lipgloss.NewStyle().Foreground(color).Bold(true).Render(n.Text)
}
