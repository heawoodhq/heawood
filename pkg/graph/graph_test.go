package graph

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// build makes a graph from "from>to" pairs, adding nodes as it meets them.
func build(t *testing.T, pairs ...string) *Graph {
	t.Helper()
	g := New()
	for _, p := range pairs {
		from, to, ok := strings.Cut(p, ">")
		if !ok {
			t.Fatalf("bad pair %q", p)
		}
		for _, id := range []string{from, to} {
			must(t, g.AddNode(Node{ID: NodeID(id), Kind: KindRole}))
		}
		must(t, g.AddEdge(Edge{From: NodeID(from), To: NodeID(to), Kind: EdgeCanAssume}))
	}
	return g
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func is(ids ...NodeID) func(Node) bool {
	return func(n Node) bool { return slices.Contains(ids, n.ID) }
}

// show renders paths as "a>b>c".
func show(paths []Path) []string {
	var out []string
	for _, p := range paths {
		ids := make([]string, len(p.Nodes))
		for i, n := range p.Nodes {
			ids[i] = string(n.ID)
		}
		out = append(out, strings.Join(ids, ">"))
	}
	return out
}

func TestAddRejectsBadInput(t *testing.T) {
	g := build(t, "a>b")
	tests := []struct {
		name string
		err  error
		want error
	}{
		{"node without ID", g.AddNode(Node{Kind: KindRole}), ErrInvalid},
		{"node without kind", g.AddNode(Node{ID: "c"}), ErrInvalid},
		{"edge without kind", g.AddEdge(Edge{From: "a", To: "b"}), ErrInvalid},
		{"edge from unknown node", g.AddEdge(Edge{From: "x", To: "b", Kind: EdgeReaches}), ErrUnknownNode},
		{"edge to unknown node", g.AddEdge(Edge{From: "a", To: "x", Kind: EdgeReaches}), ErrUnknownNode},
	}
	for _, tt := range tests {
		if !errors.Is(tt.err, tt.want) {
			t.Errorf("%s: got %v, want %v", tt.name, tt.err, tt.want)
		}
	}
	if g.NodeCount() != 2 || g.EdgeCount() != 1 {
		t.Errorf("graph changed: %d nodes, %d edges", g.NodeCount(), g.EdgeCount())
	}
}

func TestAddReplaces(t *testing.T) {
	g := build(t, "a>b")
	must(t, g.AddNode(Node{ID: "b", Kind: KindBucket, Name: "new"}))
	must(t, g.AddEdge(Edge{From: "a", To: "b", Kind: EdgeCanAssume, Props: map[string]string{"conditional": "true"}}))
	must(t, g.AddEdge(Edge{From: "a", To: "b", Kind: EdgeCanRead}))

	if g.EdgeCount() != 2 {
		t.Fatalf("got %d edges, want 2", g.EdgeCount())
	}
	for name, edges := range map[string][]Edge{"out": g.Out("a"), "in": g.In("b")} {
		if len(edges) != 2 || edges[0].Kind != EdgeCanAssume || edges[0].Props["conditional"] != "true" {
			t.Errorf("%s edges: %+v", name, edges)
		}
	}
	if n, _ := g.Node("b"); n.Name != "new" {
		t.Errorf("node not replaced: %+v", n)
	}
}

func TestPropsCannotBeChangedFromOutside(t *testing.T) {
	g := New()
	nodeProps := map[string]string{"k": "v"}
	edgeProps := map[string]string{"k": "v"}
	must(t, g.AddNode(Node{ID: "a", Kind: KindRole, Props: nodeProps}))
	must(t, g.AddNode(Node{ID: "b", Kind: KindRole}))
	must(t, g.AddEdge(Edge{From: "a", To: "b", Kind: EdgeReaches, Props: edgeProps}))

	nodeProps["k"], edgeProps["k"] = "changed", "changed"
	n, _ := g.Node("a")
	n.Props["k"] = "changed"
	g.Out("a")[0].Props["k"] = "changed"
	g.In("b")[0].Props["k"] = "changed"
	p := g.Paths(Query{From: []NodeID{"a"}, Target: is("b")})[0]
	p.Nodes[0].Props["k"] = "changed"
	p.Edges[0].Props["k"] = "changed"

	n, _ = g.Node("a")
	if n.Props["k"] != "v" || g.Out("a")[0].Props["k"] != "v" || g.In("b")[0].Props["k"] != "v" {
		t.Error("graph was changed through a shared map")
	}
}

func TestCloneIsIndependent(t *testing.T) {
	g := build(t, "a>b", "b>c")
	c := g.Clone()
	must(t, c.AddNode(Node{ID: "d", Kind: KindBucket}))
	must(t, c.AddEdge(Edge{From: "a", To: "d", Kind: EdgeCanRead}))
	must(t, c.AddEdge(Edge{From: "a", To: "b", Kind: EdgeCanAssume, Props: map[string]string{"x": "y"}}))
	must(t, g.AddEdge(Edge{From: "c", To: "a", Kind: EdgeCanAssume}))

	if g.NodeCount() != 3 || g.EdgeCount() != 3 || c.NodeCount() != 4 || c.EdgeCount() != 3 {
		t.Errorf("original %d/%d, clone %d/%d", g.NodeCount(), g.EdgeCount(), c.NodeCount(), c.EdgeCount())
	}
	if len(g.Out("a")) != 1 || g.Out("a")[0].Props != nil {
		t.Errorf("original edges changed: %+v", g.Out("a"))
	}
	if len(c.Out("c")) != 0 {
		t.Errorf("clone picked up a later change: %+v", c.Out("c"))
	}
}

func TestPaths(t *testing.T) {
	// Two routes to d, one shorter; a cycle back to a; z is unreachable.
	g := build(t, "a>b", "b>c", "c>d", "a>e", "e>d", "d>a", "z>a")

	tests := []struct {
		name string
		q    Query
		want []string
	}{
		{"shortest wins", Query{From: []NodeID{"a"}, Target: is("d")}, []string{"a>e>d"}},
		{"shortest paths first", Query{From: []NodeID{"a"}, Target: is("c", "b")}, []string{"a>b", "a>b>c"}},
		{"unreachable", Query{From: []NodeID{"a"}, Target: is("z")}, nil},
		{"start is not its own target", Query{From: []NodeID{"a"}, Target: is("a")}, nil},
		{"unknown start", Query{From: []NodeID{"x"}, Target: is("d")}, nil},
		{"no target", Query{From: []NodeID{"a"}}, nil},
		{"max depth", Query{From: []NodeID{"a"}, Target: is("d"), MaxDepth: 1}, nil},
		{"several starts", Query{From: []NodeID{"a", "c"}, Target: is("d")}, []string{"c>d"}},
		{"follow", Query{From: []NodeID{"a"}, Target: is("d"), Follow: func(e Edge) bool { return e.To != "e" }}, []string{"a>b>c>d"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := g.Paths(tt.q)
			if !slices.Equal(show(got), tt.want) {
				t.Errorf("got %v, want %v", show(got), tt.want)
			}
			for _, p := range got {
				for i, e := range p.Edges {
					if e.From != p.Nodes[i].ID || e.To != p.Nodes[i+1].ID {
						t.Errorf("edge %d does not join its nodes: %+v", i, p)
					}
				}
			}
		})
	}
}

func TestPathsDoNotDependOnInsertionOrder(t *testing.T) {
	pairs := []string{"a>b", "a>c", "b>d", "c>d", "a>y", "a>x"}
	q := Query{From: []NodeID{"a"}, Target: is("d", "x", "y")}
	want := build(t, pairs...).Paths(q)

	slices.Reverse(pairs)
	if got := build(t, pairs...).Paths(q); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", show(got), show(want))
	}
	if !slices.Equal(show(want), []string{"a>x", "a>y", "a>b>d"}) {
		t.Errorf("unexpected paths %v", show(want))
	}
}
