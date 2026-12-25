package diff

import (
	"github.com/heawoodhq/heawood/pkg/graph"
	"github.com/heawoodhq/heawood/pkg/provider"
	"github.com/heawoodhq/heawood/pkg/rules"
)

// Result is what a change would add.
type Result struct {
	// Findings are those that are new.
	Findings []rules.Finding `json:"findings"`
	// Paths lead from the internet or an agent to data that could not be
	// reached from there before.
	Paths []graph.Path `json:"paths"`
}

// Empty reports whether the change opens nothing.
func (r Result) Empty() bool { return len(r.Findings) == 0 && len(r.Paths) == 0 }

// Compare returns what after has that before did not. What the change removes
// is not reported.
func Compare(before, after provider.Analysis) Result {
	had := map[string]bool{}
	for _, f := range before.Findings {
		had[f.Key()] = true
	}
	r := Result{Findings: []rules.Finding{}, Paths: []graph.Path{}}
	for _, f := range after.Findings {
		if !had[f.Key()] {
			// The commands that fix a finding act on things that exist, and
			// these don't yet: the fix is to change what is proposed.
			f.Fix.Commands = nil
			r.Findings = append(r.Findings, f)
		}
	}
	reached := map[[2]graph.NodeID]bool{}
	for _, p := range exposed(before.Graph) {
		reached[ends(p)] = true
	}
	for _, p := range exposed(after.Graph) {
		if !reached[ends(p)] {
			r.Paths = append(r.Paths, p)
		}
	}
	return r
}

func ends(p graph.Path) [2]graph.NodeID {
	return [2]graph.NodeID{p.Nodes[0].ID, p.Nodes[len(p.Nodes)-1].ID}
}

// exposed returns the paths that start outside: at the internet, or at an agent
// that takes in outside text.
func exposed(g *graph.Graph) []graph.Path {
	if g == nil {
		return nil
	}
	out := g.Paths(graph.Query{From: []graph.NodeID{graph.Internet}, Target: rules.IsData})
	return append(out, rules.AgentPaths(g)...)
}
