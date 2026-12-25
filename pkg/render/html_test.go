package render

import (
	"strings"
	"testing"

	"github.com/heawoodhq/heawood/pkg/graph"
	"github.com/heawoodhq/heawood/pkg/rules"
)

// Names come from the account, so from whoever can name a resource in it.
func TestHTMLEscapesNames(t *testing.T) {
	var out strings.Builder
	err := HTML(&out, Report{
		Cloud: "aws", Account: "111111111111", Graph: graph.New(),
		Limitations: []string{"<script>limit</script>"},
		Findings:    []rules.Finding{{Rule: "X", Severity: rules.High, Name: `<img src=x onerror=alert(1)>`, Detail: "a\x1bb"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// The one script is ours.
	if n := strings.Count(out.String(), "<script"); n != 1 {
		t.Errorf("%d scripts", n)
	}
	if !strings.Contains(out.String(), "<script>"+reportScript+"</script>") {
		t.Error("the script was changed on the way out, so its hash won't match")
	}
	for _, bad := range []string{"<img", "<script>limit", "\x1b", "ZgotmplZ", "innerHTML"} {
		if strings.Contains(out.String(), bad) {
			t.Errorf("page contains %q", bad)
		}
	}
}

func TestDraw(t *testing.T) {
	net := graph.Node{ID: graph.Internet, Kind: graph.KindInternet}
	web := graph.Node{ID: "web", Kind: graph.KindInstance, Name: "a-very-long-instance-name-that-goes-on-and-on"}
	role := graph.Node{ID: "role", Kind: graph.KindRole, Name: "role"}
	path := graph.Path{
		Nodes: []graph.Node{net, web, role},
		Edges: []graph.Edge{{Kind: graph.EdgeReaches}, {Kind: graph.EdgeRunsAs}},
	}
	d := draw(graph.New(), []graph.Path{path, path}, []rules.Finding{{Resource: "web", Severity: rules.Critical}})
	if len(d.Nodes) != 3 || len(d.Edges) != 2 {
		t.Fatalf("%d nodes, %d edges", len(d.Nodes), len(d.Edges))
	}
	for i, n := range d.Nodes[1:] {
		if n.X <= d.Nodes[i].X {
			t.Error("columns out of order")
		}
	}
	if d.Nodes[1].Severity != "critical" || len([]rune(d.Nodes[1].Short)) > nameRunes {
		t.Errorf("%+v", d.Nodes[1])
	}
	if draw(graph.New(), nil, nil) != nil {
		t.Error("a drawing of nothing")
	}
}

// A path takes one way to a data store. The graph names every way there is.
func TestDrawNamesEveryWayToData(t *testing.T) {
	g := graph.New()
	role := graph.Node{ID: "role", Kind: graph.KindRole}
	bucket := graph.Node{ID: "bucket", Kind: graph.KindBucket}
	for _, n := range []graph.Node{role, bucket} {
		if err := g.AddNode(n); err != nil {
			t.Fatal(err)
		}
	}
	for _, k := range []graph.EdgeKind{graph.EdgeCanDelete, graph.EdgeCanRead, graph.EdgeCanWrite} {
		if err := g.AddEdge(graph.Edge{From: role.ID, To: bucket.ID, Kind: k}); err != nil {
			t.Fatal(err)
		}
	}
	d := draw(g, []graph.Path{{Nodes: []graph.Node{role, bucket}, Edges: []graph.Edge{{Kind: graph.EdgeCanDelete}}}}, nil)
	if got := d.Edges[0].Verb; got != "can read, write, delete" {
		t.Errorf("verb %q", got)
	}
}
