// Package provider is what each cloud implements. Callers work with a Provider
// and the graph it returns, and never with a cloud's own types.
package provider

import (
	"context"

	"github.com/heawoodhq/heawood/pkg/cloud"
	"github.com/heawoodhq/heawood/pkg/graph"
	"github.com/heawoodhq/heawood/pkg/rules"
)

// Provider reads one account of one cloud. It only ever reads.
type Provider interface {
	// Cloud says which cloud this is.
	Cloud() cloud.Name
	// Collect reads the account. What could not be read is listed in the
	// result; the error is for when nothing useful can be returned.
	Collect(ctx context.Context) (Result, error)
}

// Result is what one account looks like.
type Result struct {
	// Account is an AWS account, Azure subscription or GCP project.
	Account string
	Graph   *graph.Graph
	// Snapshot is what was read, in the provider's own form. Only the same
	// provider can make sense of it, to work out what a change would do.
	Snapshot    []byte
	Limitations []cloud.Limitation
}

// Analyzer makes sense of a saved snapshot. It needs no sign-in and makes no
// calls, so it works offline.
type Analyzer interface {
	Cloud() cloud.Name
	Analyze(account string, snapshot []byte) (Analysis, error)
}

// Analysis is what a snapshot shows.
type Analysis struct {
	Graph    *graph.Graph
	Findings []rules.Finding
}

// Change is something a person or agent is about to do. One field is set.
type Change struct {
	// TerraformPlan is the JSON of a saved plan (terraform show -json).
	TerraformPlan []byte
	// Command is a cloud command line, split into arguments.
	Command []string
	// ReadFile reads a file a command refers to, such as a policy document.
	// Without it, what such a command does can't be checked.
	ReadFile func(path string) ([]byte, error)
}

// Preview is an account before and after a change.
type Preview struct {
	Before, After Analysis
	// Unchecked lists parts of the change whose effect could not be worked out.
	Unchecked []string
}

// Planner works out what a change would do, from a saved snapshot. It makes no
// calls and changes nothing.
type Planner interface {
	Analyzer
	Preview(account string, snapshot []byte, change Change) (Preview, error)
}
