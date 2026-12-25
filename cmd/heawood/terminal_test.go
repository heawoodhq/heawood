package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/heawoodhq/heawood/pkg/diff"
	"github.com/heawoodhq/heawood/pkg/graph"
	"github.com/heawoodhq/heawood/pkg/rules"
)

func testScreen(w *bytes.Buffer) screen {
	return screen{w, paletteFor(func(string) string { return "" }), func() (int, int) { return 100, 40 }}
}

var found = []rules.Finding{{
	Rule: "HW-X-1", Severity: rules.Critical, Title: "Opened", Name: "web\x1b[2J", Detail: "Anyone can.",
	Fix:  rules.Fix{Summary: "Close it.", Commands: []string{"aws ec2 close"}},
	Path: &graph.Path{Nodes: []graph.Node{{Kind: graph.KindInternet}, {Name: "web", Kind: graph.KindRole}}, Edges: []graph.Edge{{Kind: graph.EdgeReaches}}},
}}

// In a terminal there is a header, signs and colour. Without those, it says
// what it says elsewhere.
func TestATerminalAddsOnlyLooks(t *testing.T) {
	for name, print := range map[string]func(screen){
		"audit": func(s screen) {
			printReport(s, graph.New(), report{Cloud: "aws", Limitations: []string{"x"}, Findings: found}, false)
		},
		"agents": func(s screen) { printReport(s, graph.New(), report{Cloud: "aws"}, true) },
		"diff": func(s screen) {
			printDiff(s, diff.Result{Findings: found, Paths: []graph.Path{*found[0].Path}}, []string{"y"})
		},
		"empty diff": func(s screen) { printDiff(s, diff.Result{}, nil) },
	} {
		var plain, styled bytes.Buffer
		print(newScreen(&plain))
		print(testScreen(&styled))
		if strings.Contains(plain.String(), "\x1b") || strings.Contains(plain.String(), "Heawood") {
			t.Errorf("%s: styled outside a terminal:\n%s", name, plain.String())
		}
		if !strings.Contains(styled.String(), "\x1b[") {
			t.Errorf("%s: no colour", name)
		}
		rows := emulate(t, styled.String()) // fails on a code from a name
		if !strings.Contains(rows[2], "Heawood") {
			t.Errorf("%s: no header in %q", name, rows)
		}
		body := strings.Join(rows[6:], "\n")
		body = strings.NewReplacer("✓ ", "", "! ", "").Replace(body)
		if strings.TrimSpace(body) != strings.TrimSpace(plain.String()) {
			t.Errorf("%s: in a terminal\n%s\nelsewhere\n%s", name, body, plain.String())
		}
	}
}

func TestATickMeansAllWasChecked(t *testing.T) {
	for _, c := range []struct {
		unchecked []string
		sign      string
	}{{nil, "✓ "}, {[]string{"aws eks create-cluster"}, "! "}} {
		var out bytes.Buffer
		printDiff(testScreen(&out), diff.Result{}, c.unchecked)
		if got := strings.Join(emulate(t, out.String()), "\n"); !strings.Contains(got, c.sign+"This change opens no new path") {
			t.Errorf("no %q in\n%s", c.sign, got)
		}
	}
}

func TestSpinnerLeavesNoTrace(t *testing.T) {
	var out bytes.Buffer
	p := testProgress(&out, 80, 24, nil)
	p.spin("Working", time.Hour)()
	if out.Len() != 0 {
		t.Errorf("drew %q for something quick", out.String())
	}
	stop := p.spin("Working", 0)
	time.Sleep(3 * frameTime)
	stop()
	if !strings.Contains(out.String(), spinner[0]) {
		t.Error("never drew")
	}
	if rows := emulate(t, out.String()); strings.TrimSpace(strings.Join(rows, "")) != "" {
		t.Errorf("left %q", rows)
	}
	working(&out, "x")() // not a terminal
}
