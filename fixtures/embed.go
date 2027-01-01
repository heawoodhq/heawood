// Package fixtures embeds the checked guard fixture corpus.
package fixtures

import "embed"

// OWASP holds fixtures/guard/owasp-llm-2026.
//
//go:embed guard/owasp-llm-2026
var OWASP embed.FS
