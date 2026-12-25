package graph

import (
	"cmp"
	"maps"
	"slices"
)

// Nodes returns every node, ordered by ID.
func (g *Graph) Nodes() []Node {
	nodes := make([]Node, 0, len(g.nodes))
	for _, n := range g.nodes {
		n.Props = maps.Clone(n.Props)
		nodes = append(nodes, n)
	}
	slices.SortFunc(nodes, func(a, b Node) int { return cmp.Compare(a.ID, b.ID) })
	return nodes
}

// Edges returns every edge, ordered by source, target and kind.
func (g *Graph) Edges() []Edge {
	sources := slices.Sorted(maps.Keys(g.out))
	edges := make([]Edge, 0, g.edges)
	for _, id := range sources {
		edges = append(edges, g.Out(id)...)
	}
	return edges
}
