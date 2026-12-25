package rules

import "github.com/heawoodhq/heawood/pkg/graph"

// IsData reports whether a node is somewhere data is kept.
func IsData(n graph.Node) bool {
	switch n.Kind {
	case graph.KindBucket, graph.KindDatabase, graph.KindSecret, graph.KindParameter:
		return true
	}
	return false
}

// acts reports whether an edge is something a caller can do with its own
// permissions, as opposed to a network connection.
func acts(e graph.Edge) bool { return e.Kind != graph.EdgeReaches }

// AgentPaths returns, for each agent, a shortest path to each data store and
// tool that whoever can steer the agent could reach through it. An agent takes
// in outside text, so what it can do is what that text may be able to make it
// do.
func AgentPaths(g *graph.Graph) []graph.Path {
	var out []graph.Path
	for _, n := range g.Nodes() {
		if n.Kind != graph.KindAgent {
			continue
		}
		out = append(out, g.Paths(graph.Query{
			From:   []graph.NodeID{n.ID},
			Target: func(n graph.Node) bool { return IsData(n) || n.Kind == graph.KindTool },
			Follow: acts,
		})...)
	}
	return out
}
