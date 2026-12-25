package graph

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
)

// Errors returned when adding to a graph.
var (
	ErrInvalid     = errors.New("invalid")
	ErrUnknownNode = errors.New("unknown node")
)

// Graph is an in-memory directed graph. Any number of goroutines may read it at
// once, but writes need external locking.
//
// The graph copies Props on the way in and on the way out, so callers can't
// change it by holding on to a map.
type Graph struct {
	nodes map[NodeID]Node
	out   map[NodeID][]Edge // sorted by (To, Kind)
	in    map[NodeID][]Edge // sorted by (From, Kind)
	edges int
}

// New returns an empty graph.
func New() *Graph {
	return &Graph{
		nodes: map[NodeID]Node{},
		out:   map[NodeID][]Edge{},
		in:    map[NodeID][]Edge{},
	}
}

// AddNode adds a node, replacing any node with the same ID. Its edges are kept.
func (g *Graph) AddNode(n Node) error {
	if n.ID == "" || n.Kind == "" {
		return fmt.Errorf("%w: node needs an ID and a kind: %q %q", ErrInvalid, n.ID, n.Kind)
	}
	n.Props = maps.Clone(n.Props)
	g.nodes[n.ID] = n
	return nil
}

// AddEdge adds an edge between two nodes already in the graph, replacing any edge
// with the same source, target and kind.
func (g *Graph) AddEdge(e Edge) error {
	if e.Kind == "" {
		return fmt.Errorf("%w: edge %q -> %q has no kind", ErrInvalid, e.From, e.To)
	}
	for _, id := range []NodeID{e.From, e.To} {
		if _, ok := g.nodes[id]; !ok {
			return fmt.Errorf("%w: %q", ErrUnknownNode, id)
		}
	}
	e.Props = maps.Clone(e.Props)

	i, found := slices.BinarySearchFunc(g.out[e.From], e, compareOut)
	if found {
		g.out[e.From][i] = e
	} else {
		g.out[e.From] = slices.Insert(g.out[e.From], i, e)
		g.edges++
	}

	j, found := slices.BinarySearchFunc(g.in[e.To], e, compareIn)
	if found {
		g.in[e.To][j] = e
	} else {
		g.in[e.To] = slices.Insert(g.in[e.To], j, e)
	}
	return nil
}

// Node returns the node with the given ID.
func (g *Graph) Node(id NodeID) (Node, bool) {
	n, ok := g.nodes[id]
	n.Props = maps.Clone(n.Props)
	return n, ok
}

// Out returns the edges that start at id, ordered by target and kind.
func (g *Graph) Out(id NodeID) []Edge { return copyEdges(g.out[id]) }

// In returns the edges that end at id, ordered by source and kind.
func (g *Graph) In(id NodeID) []Edge { return copyEdges(g.in[id]) }

// NodeCount returns the number of nodes.
func (g *Graph) NodeCount() int { return len(g.nodes) }

// EdgeCount returns the number of edges.
func (g *Graph) EdgeCount() int { return g.edges }

// Clone returns a copy that can be changed without affecting g.
func (g *Graph) Clone() *Graph {
	c := &Graph{
		nodes: make(map[NodeID]Node, len(g.nodes)),
		out:   make(map[NodeID][]Edge, len(g.out)),
		in:    make(map[NodeID][]Edge, len(g.in)),
		edges: g.edges,
	}
	for id, n := range g.nodes {
		n.Props = maps.Clone(n.Props)
		c.nodes[id] = n
	}
	// Edge Props are never changed in place (AddEdge stores its own copy and reads
	// return copies), so the two graphs can share them.
	for id, edges := range g.out {
		c.out[id] = slices.Clone(edges)
	}
	for id, edges := range g.in {
		c.in[id] = slices.Clone(edges)
	}
	return c
}

func compareOut(a, b Edge) int {
	return cmp.Or(cmp.Compare(a.To, b.To), cmp.Compare(a.Kind, b.Kind))
}

func compareIn(a, b Edge) int {
	return cmp.Or(cmp.Compare(a.From, b.From), cmp.Compare(a.Kind, b.Kind))
}

func copyEdges(edges []Edge) []Edge {
	c := slices.Clone(edges)
	for i := range c {
		c[i].Props = maps.Clone(c[i].Props)
	}
	return c
}
