// Package ui provides shared Lipgloss v2 styles and NO_COLOR handling.
package ui

import (
	"os"

	"charm.land/lipgloss/v2"
)

// Color constants matching the project's terminal palette.
const (
	ColorPrimary   = "99"
	ColorSecondary = "241"
	ColorPass      = "42"
	ColorFail      = "196"
	ColorWarn      = "214"
	ColorValue     = "250"
	ColorDivider   = "238"
)

// Theme holds styles used across CLI and TUI renderers.
type Theme struct {
	NoColor     bool
	Title       lipgloss.Style
	Header      lipgloss.Style
	Key         lipgloss.Style
	Value       lipgloss.Style
	Dim         lipgloss.Style
	Pass        lipgloss.Style
	Fail        lipgloss.Style
	Warn        lipgloss.Style
	Divider     lipgloss.Style
	TabActive   lipgloss.Style
	TabInactive lipgloss.Style
	Box         lipgloss.Style
}

// NewTheme returns a Theme with ANSI color disabled when noColor is true.
func NewTheme(noColor bool) Theme {
	if noColor {
		return Theme{
			NoColor:     true,
			Title:       lipgloss.NewStyle(),
			Header:      lipgloss.NewStyle(),
			Key:         lipgloss.NewStyle().Width(16),
			Value:       lipgloss.NewStyle(),
			Dim:         lipgloss.NewStyle(),
			Pass:        lipgloss.NewStyle(),
			Fail:        lipgloss.NewStyle(),
			Warn:        lipgloss.NewStyle(),
			Divider:     lipgloss.NewStyle(),
			TabActive:   lipgloss.NewStyle().Padding(0, 1),
			TabInactive: lipgloss.NewStyle().Padding(0, 1),
			Box:         lipgloss.NewStyle().Border(lipgloss.NormalBorder()).Padding(0, 1),
		}
	}

	return Theme{
		NoColor: false,
		Title:   lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(ColorPrimary)),
		Header:  lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(ColorSecondary)),
		Key:     lipgloss.NewStyle().Width(16).Foreground(lipgloss.Color(ColorSecondary)),
		Value:   lipgloss.NewStyle().Foreground(lipgloss.Color(ColorValue)),
		Dim:     lipgloss.NewStyle().Foreground(lipgloss.Color(ColorSecondary)),
		Pass:    lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(ColorPass)),
		Fail:    lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(ColorFail)),
		Warn:    lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(ColorWarn)),
		Divider: lipgloss.NewStyle().Foreground(lipgloss.Color(ColorDivider)),
		TabActive: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("230")).
			Background(lipgloss.Color(ColorPrimary)).
			Padding(0, 1),
		TabInactive: lipgloss.NewStyle().
			Foreground(lipgloss.Color(ColorSecondary)).
			Padding(0, 1),
		Box: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color(ColorDivider)).
			Padding(0, 1),
	}
}

// ShouldDisableColor checks --no-color, NO_COLOR, TERM=dumb, and non-TTY stdout.
func ShouldDisableColor(noColorFlag bool, stdout *os.File) bool {
	if noColorFlag {
		return true
	}
	if _, set := os.LookupEnv("NO_COLOR"); set {
		return true
	}
	if os.Getenv("TERM") == "dumb" {
		return true
	}
	if stdout == nil {
		return true
	}
	info, err := stdout.Stat()
	if err != nil {
		return true
	}
	return info.Mode()&os.ModeCharDevice == 0
}
