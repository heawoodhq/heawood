package render

import "github.com/heawoodhq/heawood/pkg/rules"

// Style says how text looks in a terminal: each field is what goes in an SGR
// escape code. The zero value is plain text, which is what programs, files and
// agents get.
type Style struct {
	Brand, Strong, Dim, Good, Warn, Bad string
	// Severities are by rules.Severity.
	Severities [rules.Critical + 1]string
}

// Plain has no escape codes.
var Plain Style

// Paint puts text in a style. Text from an account has to be cleaned first.
func Paint(style, text string) string {
	if style == "" || text == "" {
		return text
	}
	return "\x1b[" + style + "m" + text + "\x1b[0m"
}
