package graph

import (
	"fmt"
	"math/rand/v2"
	"testing"
)

// synthetic builds a 50,000-node account-shaped graph with a fixed seed:
// internet -> load balancers -> instances -> roles -> data stores, plus
// functions that run as roles and roles that can assume other roles.
func synthetic(tb testing.TB) *Graph {
	tb.Helper()
	const (
		balancers = 500
		instances = 20_000
		functions = 9_499
		roles     = 10_000
		stores    = 10_000
	)
	rng := rand.New(rand.NewPCG(1, 2))
	g := New()
	id := func(kind NodeKind, i int) NodeID {
		return NodeID(fmt.Sprintf("arn:aws:test:eu-west-1:111111111111:%s/%06d", kind, i))
	}
	add := func(kind NodeKind, n int) {
		for i := range n {
			must(tb, g.AddNode(Node{ID: id(kind, i), Kind: kind, Name: fmt.Sprintf("%s-%d", kind, i), Region: "eu-west-1"}))
		}
	}
	link := func(from, to NodeID, kind EdgeKind) {
		must(tb, g.AddEdge(Edge{From: from, To: to, Kind: kind}))
	}

	must(tb, g.AddNode(Node{ID: Internet, Kind: KindInternet}))
	add(KindLoadBalancer, balancers)
	add(KindInstance, instances)
	add(KindFunction, functions)
	add(KindRole, roles)
	add(KindBucket, stores)

	for i := range balancers {
		link(Internet, id(KindLoadBalancer, i), EdgeReaches)
		for range 4 {
			link(id(KindLoadBalancer, i), id(KindInstance, rng.IntN(instances)), EdgeReaches)
		}
	}
	for i := range instances {
		link(id(KindInstance, i), id(KindRole, rng.IntN(roles)), EdgeRunsAs)
		for range 2 {
			link(id(KindInstance, i), id(KindInstance, rng.IntN(instances)), EdgeReaches)
		}
	}
	for i := range functions {
		link(id(KindFunction, i), id(KindRole, rng.IntN(roles)), EdgeRunsAs)
	}
	for i := range roles {
		for range 10 {
			link(id(KindRole, i), id(KindBucket, rng.IntN(stores)), EdgeCanRead)
		}
		link(id(KindRole, i), id(KindRole, rng.IntN(roles)), EdgeCanAssume)
	}
	if g.NodeCount() != 50_000 {
		tb.Fatalf("got %d nodes", g.NodeCount())
	}
	return g
}

func benchmarkPaths(b *testing.B, target func(Node) bool) {
	g := synthetic(b)
	var paths []Path
	for b.Loop() {
		paths = g.Paths(Query{From: []NodeID{Internet}, Target: target})
	}
	b.ReportMetric(float64(len(paths)), "paths")
	b.ReportMetric(float64(g.EdgeCount()), "edges")
}

func BenchmarkBuild(b *testing.B) {
	for b.Loop() {
		synthetic(b)
	}
}

func BenchmarkClone(b *testing.B) {
	g := synthetic(b)
	for b.Loop() {
		g.Clone()
	}
}

// The search walks everything reachable whether or not it finds anything.
func BenchmarkPathsNoTarget(b *testing.B) {
	benchmarkPaths(b, func(Node) bool { return false })
}

func BenchmarkPathsAllDataStores(b *testing.B) {
	benchmarkPaths(b, func(n Node) bool { return n.Kind == KindBucket })
}
