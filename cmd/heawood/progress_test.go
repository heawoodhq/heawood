package main

import (
	"bytes"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/heawoodhq/heawood/pkg/provider"
)

var escape = regexp.MustCompile("^\x1b\\[([?0-9;]*)([A-Za-z])")

// emulate shows what a terminal would after some output. It knows only the
// escape codes that progress uses, and fails on others.
func emulate(t *testing.T, output string) []string {
	t.Helper()
	var rows []string
	row, col := 0, 0
	for output != "" {
		if at := escape.FindStringSubmatchIndex(output); at != nil {
			arg, code := output[at[2]:at[3]], output[at[4]:at[5]]
			switch {
			case code == "m" || strings.HasPrefix(arg, "?"):
			case code == "A":
				n, _ := strconv.Atoi(arg)
				if row -= n; row < 0 {
					t.Fatal("moved above the first line")
				}
			case code == "K" && arg == "2":
				if row < len(rows) {
					rows[row] = ""
				}
			case code == "J" && arg == "":
				rows = rows[:min(row, len(rows))]
			default:
				t.Fatalf("unknown escape code %q", output[:at[1]])
			}
			output = output[at[1]:]
			continue
		}
		r, size := utf8.DecodeRuneInString(output)
		output = output[size:]
		switch r {
		case '\n':
			row, col = row+1, 0
		case '\r':
			col = 0
		default:
			for len(rows) <= row {
				rows = append(rows, "")
			}
			if line := []rune(rows[row]); col != len(line) {
				t.Fatalf("wrote over %q", rows[row])
			}
			rows[row] += string(r)
			col++
		}
	}
	return rows
}

func testProgress(w *bytes.Buffer, width, height int, env map[string]string) *progress {
	return &progress{w: w, title: "Reading AWS account", began: time.Now(), size: func() (int, int) { return width, height },
		colour: paletteFor(func(k string) string { return env[k] }), quit: make(chan struct{}), done: make(chan struct{})}
}

var halfway = []provider.Step{
	{Name: "Identity", State: provider.Finished, Found: "24 roles, 3 users"},
	{Name: "Compute", State: provider.Running, Done: 8, Total: 17, Reading: []string{"eu-west-1", "bucket\x1b[2J", "us-east-1"}},
	{Name: "Network"},
}

func TestProgressRedrawsInPlace(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"true colour": {"COLORTERM": "truecolor"}, "256 colours": {"TERM": "xterm-256color"}, "16 colours": {"TERM": "xterm"}, "no colour": {"NO_COLOR": "1"},
	} {
		var out bytes.Buffer
		p := testProgress(&out, 100, 40, env)
		out.WriteString("before\n")
		for range 3 {
			p.draw(p.lines(time.Now())) // signing in
			p.frame++
		}
		p.update(halfway)
		for range 200 {
			p.draw(p.lines(time.Now()))
			p.frame++
		}
		got := strings.Join(emulate(t, out.String()), "\n")
		for _, want := range []string{"before\n", "Reading AWS account", "✓ Identity", "24 roles, 3 users", "Compute", " 8/17", "eu-west-1, bucket?[2J, us-east-1", "○ Network", "ctrl+c"} {
			if strings.Count(got, want) != 1 {
				t.Errorf("%s: %q is there %d times in\n%s", name, want, strings.Count(got, want), got)
			}
		}
		if env["NO_COLOR"] != "" && regexp.MustCompile("\x1b\\[[0-9;]*m").MatchString(out.String()) {
			t.Error("coloured in spite of NO_COLOR")
		}

		close(p.done)
		done := append([]provider.Step(nil), halfway...)
		done[1] = provider.Step{Name: "Compute", State: provider.Finished, Unread: 1}
		done[2] = provider.Step{Name: "Network", State: provider.Finished, Found: "none"}
		p.update(done)
		p.stop(true)
		got = strings.Join(emulate(t, out.String()), "\n")
		if strings.Contains(got, "ctrl+c") || !strings.Contains(got, "! Compute") || !strings.Contains(got, "1 not readable") || !strings.HasSuffix(out.String(), "\x1b[?25h") {
			t.Errorf("%s: at the end\n%s", name, got)
		}
	}
}

func TestProgressFitsTheTerminal(t *testing.T) {
	for _, size := range [][2]int{{100, 40}, {40, 40}, {12, 40}, {1, 40}, {80, 5}, {80, 1}} {
		var out bytes.Buffer
		p := testProgress(&out, size[0], size[1], map[string]string{"COLORTERM": "truecolor"})
		p.update(halfway)
		for range 5 {
			p.draw(p.lines(time.Now()))
		}
		rows := emulate(t, out.String())
		if len(rows) >= size[1] {
			t.Errorf("%v: %d lines", size, len(rows))
		}
		for _, r := range rows {
			if len([]rune(r)) >= size[0] {
				t.Errorf("%v: %q would wrap", size, r)
			}
		}
	}
}

func TestProgressAfterAFailure(t *testing.T) {
	for _, steps := range [][]provider.Step{nil, halfway} {
		var out bytes.Buffer
		p := testProgress(&out, 80, 24, nil)
		if steps != nil {
			p.update(steps)
		}
		close(p.done)
		p.stop(false)
		if got := strings.Join(emulate(t, out.String()), "\n"); !strings.Contains(got, "✗") {
			t.Errorf("no failure in\n%s", got)
		}
	}
}

func TestNoProgressOutsideATerminal(t *testing.T) {
	if newProgress(&bytes.Buffer{}, "x") != nil {
		t.Error("drew in a buffer")
	}
	f, err := os.CreateTemp(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if newProgress(f, "x") != nil {
		t.Error("drew in a file")
	}
	(*progress)(nil).stop(true)
}

func TestLogo(t *testing.T) {
	for _, row := range mark {
		if len(row) != len(mark[0]) || len(row)%2 != 0 || len(mark)%2 != 0 {
			t.Errorf("%q does not fill whole characters", row)
		}
	}
	for style, want := range map[string]string{"31": "\x1b[41m", "38;5;167": "\x1b[48;5;167m", "38;2;229;72;77": "\x1b[48;2;229;72;77m"} {
		if got := markLines(style)[1].render(80); !strings.Contains(got, want) {
			t.Errorf("%s: %q", style, got)
		}
	}
	if got := markLines("")[1].render(80); strings.Contains(got, "\x1b") || got != "██▀ ▀██" {
		t.Errorf("without colour %q", got)
	}
	// It gives way to a small one when there is little room.
	for _, c := range []struct {
		width, height int
		big           bool
	}{{100, 40, true}, {40, 40, false}, {100, 15, false}} {
		p := testProgress(&bytes.Buffer{}, c.width, c.height, nil)
		p.update(halfway)
		if big := len(p.summary(true)) > 8; big != c.big {
			t.Errorf("%dx%d: big %v", c.width, c.height, big)
		}
	}
}
