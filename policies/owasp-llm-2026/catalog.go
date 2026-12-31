// Package owaspllm2026 embeds the reviewed OWASP LLM 2026 policy pack.
package owaspllm2026

import _ "embed"

// Catalog is the reviewed rule catalogue for the pack.
//
//go:embed catalog.yaml
var Catalog []byte
