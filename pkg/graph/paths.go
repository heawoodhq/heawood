package graph

import (
	"cmp"
	"maps"
	"slices"
)

// Path is a chain of edges. Nodes has one more entry than Edges.
type Path struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}

// Query describes a path search.
type Query struct {
	// From lists the starting nodes. IDs that aren't in the graph are ignored.
	From []NodeID
	// Target picks the nodes to find paths to. It is required.
	Target func(Node) bool
	// Follow limits which edges are walked. Nil walks them all.
	Follow func(Edge) bool
	// MaxDepth is the most edges a path may have. Zero means no limit.
	MaxDepth int
}

// Paths returns one shortest path to each target reachable from the starting
// nodes, shortest first and then by target ID. A starting node is not reported as
// its own target.
//
// The result depends only on what is in the graph and the order of From, not on
// the order things were added. Target and Follow must not change the Props they
// are given.
func (g *Graph) Paths(q Query) []Path {
	if q.Target == nil {
		return nil
	}

	// Breadth-first search. via holds the edge each node was first reached by;
	// starting nodes have none.
	via := map[NodeID]*Edge{}
	var frontier []NodeID
	for _, id := range q.From {
		if _, ok := g.nodes[id]; !ok {
			continue
		}
		if _, seen := via[id]; !seen {
			via[id] = nil
			frontier = append(frontier, id)
		}
	}

	var paths []Path
	for depth := 1; len(frontier) > 0 && (q.MaxDepth == 0 || depth <= q.MaxDepth); depth++ {
		var next, found []NodeID
		for _, id := range frontier {
			edges := g.out[id]
			for i := range edges {
				e := &edges[i]
				if _, seen := via[e.To]; seen || (q.Follow != nil && !q.Follow(*e)) {
					continue
				}
				via[e.To] = e
				next = append(next, e.To)
				if q.Target(g.nodes[e.To]) {
					found = append(found, e.To)
				}
			}
		}
		slices.SortFunc(found, cmp.Compare[NodeID])
		for _, id := range found {
			paths = append(paths, g.trace(id, via))
		}
		frontier = next
	}
	return paths
}

// trace walks back from a target to the start it was reached from.
func (g *Graph) trace(target NodeID, via map[NodeID]*Edge) Path {
	var p Path
	id := target
	for e := via[id]; e != nil; e = via[id] {
		edge := *e
		edge.Props = maps.Clone(edge.Props)
		p.Edges = append(p.Edges, edge)
		n, _ := g.Node(id)
		p.Nodes = append(p.Nodes, n)
		id = e.From
	}
	start, _ := g.Node(id)
	p.Nodes = append(p.Nodes, start)
	slices.Reverse(p.Nodes)
	slices.Reverse(p.Edges)
	return p
}
