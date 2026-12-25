package render

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/heawoodhq/heawood/pkg/graph"
	"github.com/heawoodhq/heawood/pkg/rules"
)

//go:embed report.html.tmpl
var reportTemplate string

//go:embed report.js
var reportScript string

// scriptHash lets the page's own script run, and no other.
var scriptHash = func() string {
	sum := sha256.Sum256([]byte(reportScript))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}()

var reportHTML = template.Must(template.New("report").Funcs(template.FuncMap{
	"label": Label,
	"clean": Clean,
	"steps": steps,
	"area":  area,
	"ids":   nodeIDs,
	"add":   func(a, b int) int { return a + b },
}).Parse(reportTemplate))

// Report is what the HTML page shows.
type Report struct {
	Cloud, Account string
	TakenAt        time.Time
	Limitations    []string
	// Findings are expected worst first.
	Findings   []rules.Finding
	Graph      *graph.Graph
	AgentPaths []graph.Path
}

type step struct{ Verb, Label string }

// steps is a path as the page lists it: each node with how it is got to.
func steps(p graph.Path) []step {
	out := make([]step, len(p.Nodes))
	for i, n := range p.Nodes {
		out[i].Label = Label(n)
		if i > 0 {
			out[i].Verb = verb(p.Edges[i-1])
		}
	}
	return out
}

// nodeIDs lists what a finding is about, as JSON, for the page to match against
// the graph.
func nodeIDs(f rules.Finding) string {
	ids := []graph.NodeID{f.Resource}
	if f.Path != nil {
		for _, n := range f.Path.Nodes {
			ids = append(ids, n.ID)
		}
	}
	b, _ := json.Marshal(ids) // strings always marshal
	return string(b)
}

type count struct {
	Severity string
	N        int
}

// HTML writes the report as one page that needs nothing else: its style and
// script are in it, and it requests nothing.
func HTML(w io.Writer, r Report) error {
	var counts []count
	for s := rules.Critical; s >= rules.Info; s-- {
		var n int
		for _, f := range r.Findings {
			if f.Severity == s {
				n++
			}
		}
		if n > 0 {
			counts = append(counts, count{s.String(), n})
		}
	}
	paths := slices.Clone(r.AgentPaths)
	for _, f := range r.Findings {
		if f.Path != nil {
			paths = append(paths, *f.Path)
		}
	}
	agents := Branches(r.Graph, r.AgentPaths)
	return reportHTML.Execute(w, struct {
		Report
		Cloud      string
		Read       string
		Counts     []count
		Agents     []*Branch
		Areas      []areaBar
		Drawing    *drawing
		Resources  int
		Policy     string
		Script     template.JS
		NodeWidth  int
		NodeHeight int
	}{
		Report:    r,
		Cloud:     strings.ToUpper(r.Cloud),
		Read:      r.TakenAt.Local().Format("2 January 2006, 15:04"),
		Counts:    counts,
		Agents:    agents,
		Areas:     areas(r.Findings),
		Drawing:   draw(r.Graph, paths, r.Findings),
		Resources: len(r.Graph.Nodes()),
		Policy:    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src '" + scriptHash + "'",
		Script:    template.JS(reportScript), // our own file, embedded above
		NodeWidth: nodeWidth, NodeHeight: nodeHeight,
	})
}
