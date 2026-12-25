package rules

import (
	"cmp"
	"slices"

	"github.com/heawoodhq/heawood/pkg/graph"
)

// Severity says how bad a finding is. Higher is worse.
type Severity int

// The severities.
const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severities = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < 0 || int(s) >= len(severities) {
		return "unknown"
	}
	return severities[s]
}

// MarshalText writes the severity by name.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// Fix says what to change. Heawood never makes the change itself.
type Fix struct {
	Summary string `json:"summary"`
	// Commands are CLI commands; values in <angle brackets> are for the reader
	// to fill in.
	Commands []string `json:"commands,omitempty"`
}

// Finding is something wrong. Its identity is the rule and the resource, so it
// stays the same from one snapshot to the next.
type Finding struct {
	Rule     string       `json:"rule"`
	Severity Severity     `json:"severity"`
	Title    string       `json:"title"`
	Resource graph.NodeID `json:"resource"`
	Name     string       `json:"name"`
	Detail   string       `json:"detail,omitempty"`
	// Path shows how the resource is reached, when that is the point.
	Path *graph.Path `json:"path,omitempty"`
	Fix  Fix         `json:"fix"`
}

// Key identifies a finding.
func (f Finding) Key() string { return f.Rule + "|" + string(f.Resource) }

// Sort puts the worst first, then orders by rule and resource, and drops
// repeats of the same finding.
func Sort(findings []Finding) []Finding {
	slices.SortStableFunc(findings, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(b.Severity, a.Severity), cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.Resource, b.Resource))
	})
	return slices.CompactFunc(findings, func(a, b Finding) bool { return a.Key() == b.Key() })
}
