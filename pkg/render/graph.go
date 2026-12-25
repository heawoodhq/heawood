package render

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/heawoodhq/heawood/pkg/graph"
	"github.com/heawoodhq/heawood/pkg/rules"
)

// The size of the drawing's parts, in SVG units.
const (
	nodeWidth, nodeHeight = 208, 46
	columnGap, rowGap     = 180, 16
	margin                = 12
	nameRunes             = 26
)

type drawnNode struct {
	ID, Kind, Name, Short string
	// Severity is that of the worst finding about this node, if any.
	Severity string
	X, Y     int
	column   int
}

type drawnEdge struct {
	From, To, Verb string
	Curve          string
	LabelX, LabelY int
}

type drawing struct {
	Width, Height int
	Nodes         []*drawnNode
	Edges         []drawnEdge
}

// draw lays out every step of the given paths as one graph, in columns from
// where a path starts to where it ends. It returns nil when there is no step.
func draw(g *graph.Graph, paths []graph.Path, findings []rules.Finding) *drawing {
	nodes := map[graph.NodeID]*drawnNode{}
	type pair struct{ from, to graph.NodeID }
	verbsOf := map[pair][]string{}
	var pairs []pair
	for _, p := range paths {
		for i, n := range p.Nodes {
			d := nodes[n.ID]
			if d == nil {
				name := n.Name
				if name == "" || n.Kind == graph.KindInternet {
					name = string(n.ID)
				}
				name = Clean(name)
				d = &drawnNode{ID: string(n.ID), Kind: strings.ReplaceAll(string(n.Kind), "_", " "), Name: name, Short: shorten(name)}
				nodes[n.ID] = d
			}
			d.column = max(d.column, i)
			if i == 0 {
				continue
			}
			k := pair{p.Nodes[i-1].ID, n.ID}
			if _, seen := verbsOf[k]; !seen {
				pairs = append(pairs, k)
			}
			v := verb(p.Edges[i-1])
			// A path takes one way to a data store; say every way there is.
			if isData(p.Edges[i-1].Kind) {
				if every := stepVerbs(g, k.from, k.to); every != "" {
					v = every
				}
			}
			if !slices.Contains(verbsOf[k], v) {
				verbsOf[k] = append(verbsOf[k], v)
			}
		}
	}
	if len(pairs) == 0 {
		return nil
	}
	// Findings are worst first, so the first one about a node is its severity.
	for _, f := range findings {
		if n := nodes[f.Resource]; n != nil && n.Severity == "" {
			n.Severity = f.Severity.String()
		}
	}

	var columns [][]*drawnNode
	for _, n := range nodes {
		for len(columns) <= n.column {
			columns = append(columns, nil)
		}
		columns[n.column] = append(columns[n.column], n)
	}
	// Each column follows the order of what leads to it, which keeps most lines
	// from crossing.
	parents := map[string][]graph.NodeID{}
	for _, k := range pairs {
		parents[string(k.to)] = append(parents[string(k.to)], k.from)
	}
	height := 0
	for _, column := range columns {
		slices.SortFunc(column, func(a, b *drawnNode) int { return cmp.Compare(a.ID, b.ID) })
		above := func(n *drawnNode) float64 {
			var sum, count float64
			for _, id := range parents[n.ID] {
				if p := nodes[id]; p.column < n.column {
					sum, count = sum+float64(p.Y), count+1
				}
			}
			if count == 0 {
				return 0
			}
			return sum / count
		}
		slices.SortStableFunc(column, func(a, b *drawnNode) int { return cmp.Compare(above(a), above(b)) })
		for i, n := range column {
			n.X = margin + n.column*(nodeWidth+columnGap)
			n.Y = margin + i*(nodeHeight+rowGap)
		}
		height = max(height, len(column)*(nodeHeight+rowGap)-rowGap)
	}

	d := &drawing{
		Width:  2*margin + len(columns)*(nodeWidth+columnGap) - columnGap,
		Height: 2*margin + height,
	}
	for _, column := range columns {
		d.Nodes = append(d.Nodes, column...)
	}
	for _, k := range pairs {
		from, to := nodes[k.from], nodes[k.to]
		x1, y1 := from.X+nodeWidth, from.Y+nodeHeight/2
		x2, y2 := to.X, to.Y+nodeHeight/2
		bend := columnGap / 2
		d.Edges = append(d.Edges, drawnEdge{
			From: from.ID, To: to.ID, Verb: strings.Join(verbsOf[k], ", "),
			Curve:  fmt.Sprintf("M%d,%d C%d,%d %d,%d %d,%d", x1, y1, x1+bend, y1, x2-bend, y2, x2, y2),
			LabelX: (x1 + x2) / 2, LabelY: (y1+y2)/2 - 5,
		})
	}
	return d
}

// shorten keeps the ends of a long name, which is where names tend to differ.
func shorten(name string) string {
	r := []rune(name)
	if len(r) <= nameRunes {
		return name
	}
	return string(r[:nameRunes-10]) + "…" + string(r[len(r)-9:])
}
