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

// Step is one part of reading an account.
type Step struct {
	Name  string
	State StepState
	// Done and Total count what is read, such as regions. Total is zero when
	// there is nothing to count.
	Done, Total int
	// Reading lists what is being read now.
	Reading []string
	// Found sums up what a finished step read.
	Found string
	// Unread is how many kinds of read failed.
	Unread int
}

// StepState is how far a step has got.
type StepState int

const (
	// Waiting means the step has not started.
	Waiting StepState = iota
	// Running means it has started and not ended.
	Running
	// Finished means it has ended.
	Finished
)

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

// Unknown starts an argument whose value the shell only works out when the
// command runs, such as a variable.
const Unknown = "$"

// Change is something a person or agent is about to do. One field is set.
type Change struct {
	// TerraformPlan is the JSON of a saved plan (terraform show -json).
	TerraformPlan []byte
	// Commands are command lines, split into arguments, in the order they
	// will run. Those that are not for the planner's cloud are ignored.
	Commands [][]string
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
	// Mutates reports whether a command line would change something in this
	// planner's cloud. It needs no snapshot.
	Mutates(argv []string) bool
}
