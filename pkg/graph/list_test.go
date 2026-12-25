package graph

import (
	"slices"
	"testing"
)

func TestNodesAndEdgesAreOrderedCopies(t *testing.T) {
	g := build(t, "c>a", "b>c", "b>a")
	must(t, g.AddNode(Node{ID: "a", Kind: KindRole, Props: map[string]string{"k": "v"}}))

	var nodes, edges []string
	for _, n := range g.Nodes() {
		nodes = append(nodes, string(n.ID))
	}
	for _, e := range g.Edges() {
		edges = append(edges, string(e.From+">"+e.To))
	}
	if !slices.Equal(nodes, []string{"a", "b", "c"}) || !slices.Equal(edges, []string{"b>a", "b>c", "c>a"}) {
		t.Errorf("nodes %v, edges %v", nodes, edges)
	}

	g.Nodes()[0].Props["k"] = "changed"
	if n, _ := g.Node("a"); n.Props["k"] != "v" {
		t.Error("graph was changed through a shared map")
	}
}
