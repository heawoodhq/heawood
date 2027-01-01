// Package contracts embeds the frozen guard wire contracts for runtime use.
package contracts

import "embed"

// V1 holds the frozen v1 JSON Schema files. The fixture corpus stays on disk
// for the contract runner.
//
//go:embed v1/*.schema.json
var V1 embed.FS
