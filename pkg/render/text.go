package render

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"

	"github.com/heawoodhq/heawood/pkg/graph"
	"github.com/heawoodhq/heawood/pkg/rules"
)

var verbs = map[graph.EdgeKind]string{
	graph.EdgeReaches: "reaches", graph.EdgeRunsAs: "runs as", graph.EdgeCanAssume: "can assume", graph.EdgeInvokes: "calls",
	graph.EdgeCanRead: "read", graph.EdgeCanWrite: "write", graph.EdgeCanDelete: "delete",
}

// Clean removes control characters, so that a name chosen by someone else can't
// move the cursor or recolour the terminal.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return '?'
		}
		return r
	}, s)
}

// Label names a node and says what it is.
func Label(n graph.Node) string {
	if n.Kind == graph.KindInternet {
		return "internet"
	}
	name := n.Name
	if name == "" {
		name = string(n.ID)
	}
	return Clean(name) + " (" + strings.ReplaceAll(string(n.Kind), "_", " ") + ")"
}

func isData(k graph.EdgeKind) bool {
	return k == graph.EdgeCanRead || k == graph.EdgeCanWrite || k == graph.EdgeCanDelete
}

// verb says what an edge lets its source do, including ports.
func verb(e graph.Edge) string {
	v := verbs[e.Kind]
	if isData(e.Kind) {
		v = "can " + v
	}
	if ports := e.Props["ports"]; ports != "" {
		v += " on " + ports
	}
	if e.Props["conditional"] == "true" {
		v += " (with conditions)"
	}
	return Clean(v)
}

// Path writes a path one step to a line, indented under its start.
func Path(w io.Writer, st Style, indent string, p graph.Path) {
	for i, n := range p.Nodes {
		if i == 0 {
			fmt.Fprintf(w, "%s%s\n", indent, Label(n))
			continue
		}
		step := "└─ " + verb(p.Edges[i-1]) + " ─▶"
		fmt.Fprintf(w, "%s%s%s %s\n", indent, strings.Repeat("   ", i-1), Paint(st.Dim, step), Label(n))
	}
}

// Findings writes each finding with its path and fix.
func Findings(w io.Writer, st Style, findings []rules.Finding) {
	for _, f := range findings {
		severity := strings.ToUpper(f.Severity.String())
		fmt.Fprintf(w, "%s%*s  %s  %s\n", Paint(st.Severities[f.Severity], severity), 8-len(severity), "", Paint(st.Dim, f.Rule), Paint(st.Strong, f.Title))
		fmt.Fprintf(w, "  %s\n", Clean(f.Name))
		if f.Detail != "" {
			fmt.Fprintf(w, "  %s\n", Clean(f.Detail))
		}
		if f.Path != nil {
			Path(w, st, "    ", *f.Path)
		}
		fmt.Fprintf(w, "  %s %s\n", Paint(st.Good, "Fix:"), Clean(f.Fix.Summary))
		for _, c := range f.Fix.Commands {
			fmt.Fprintf(w, "    %s\n", Paint(st.Dim, Clean(c)))
		}
		fmt.Fprintln(w)
	}
}

// Summary counts findings by severity, worst first.
func Summary(st Style, findings []rules.Finding) string {
	counts := map[rules.Severity]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}
	var parts []string
	for s := rules.Critical; s >= rules.Info; s-- {
		if counts[s] > 0 {
			parts = append(parts, Paint(st.Severities[s], fmt.Sprintf("%d %s", counts[s], s)))
		}
	}
	if len(parts) == 0 {
		return Paint(st.Good, "No findings.")
	}
	noun := "findings"
	if len(findings) == 1 {
		noun = "finding"
	}
	return fmt.Sprintf("%d %s: %s.", len(findings), noun, strings.Join(parts, ", "))
}

// Branch is one node of the paths from a start, with shared steps joined.
type Branch struct {
	Node graph.Node
	// Verbs says what the node above can do to this one. It is empty at a start.
	Verbs    string
	Children []*Branch
}

// Branches joins paths that share a start into one tree each. The graph supplies
// every way each step is possible, not only the one the path took.
func Branches(g *graph.Graph, paths []graph.Path) []*Branch {
	var roots []*Branch
	child := func(list *[]*Branch, n graph.Node, verbs func() string) *Branch {
		if i := slices.IndexFunc(*list, func(b *Branch) bool { return b.Node.ID == n.ID }); i >= 0 {
			return (*list)[i]
		}
		b := &Branch{Node: n, Verbs: verbs()}
		*list = append(*list, b)
		return b
	}
	for _, p := range paths {
		b := child(&roots, p.Nodes[0], func() string { return "" })
		for _, n := range p.Nodes[1:] {
			from := b.Node.ID
			b = child(&b.Children, n, func() string { return stepVerbs(g, from, n.ID) })
		}
	}
	return roots
}

// Tree draws paths that share a start as one tree.
func Tree(w io.Writer, st Style, g *graph.Graph, paths []graph.Path) {
	var draw func(b *Branch, prefix string)
	draw = func(b *Branch, prefix string) {
		for i, c := range b.Children {
			branch, next := "├─ ", "│  "
			if i == len(b.Children)-1 {
				branch, next = "└─ ", "   "
			}
			fmt.Fprintf(w, "%s %s", Paint(st.Dim, prefix+branch+c.Verbs), Label(c.Node))
			if tools := c.Node.Props["tools"]; tools != "" {
				fmt.Fprintf(w, ": %s", Clean(tools))
			}
			fmt.Fprintln(w)
			draw(c, prefix+next)
		}
	}
	for _, r := range Branches(g, paths) {
		fmt.Fprintln(w, Paint(st.Strong, Label(r.Node)))
		draw(r, "")
		fmt.Fprintln(w)
	}
}

// stepVerbs says everything from can do to to, such as "can read, delete".
func stepVerbs(g *graph.Graph, from, to graph.NodeID) string {
	var data, other []string
	for _, e := range g.Out(from) {
		if e.To != to {
			continue
		}
		switch e.Kind {
		case graph.EdgeCanRead, graph.EdgeCanWrite, graph.EdgeCanDelete:
			data = append(data, verbs[e.Kind])
		case graph.EdgeReaches:
		default:
			other = append(other, verb(e))
		}
	}
	// Read, write, delete reads better than alphabetical.
	order := []string{"read", "write", "delete"}
	slices.SortFunc(data, func(a, b string) int { return slices.Index(order, a) - slices.Index(order, b) })
	if len(data) > 0 {
		other = append(other, "can "+strings.Join(data, ", "))
	}
	return strings.Join(other, ", ")
}
