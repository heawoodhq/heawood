package main

import (
	"fmt"
	"io"
	"math"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/heawoodhq/heawood/pkg/provider"
	"github.com/heawoodhq/heawood/pkg/render"
	"golang.org/x/term"
)

const (
	frameTime = 80 * time.Millisecond
	barWidth  = 24
)

var (
	spinner = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	pulse   = []string{"◇", "◈", "◆", "◈"}
)

// progress draws the steps of a read in a terminal, and keeps redrawing them. A
// nil one draws nothing.
type progress struct {
	w      io.Writer
	size   func() (width, height int)
	colour palette
	title  string

	mu      sync.Mutex
	steps   []provider.Step
	began   time.Time
	started []time.Time // of each step
	took    []time.Duration
	shown   float64 // how much of the bar is drawn, which trails behind the truth
	at      int     // the step the bar is for
	frame   int
	drawn   int // lines on the screen

	quit, done chan struct{}
}

// newProgress starts drawing, or returns nil if w is not a terminal that a
// person is looking at.
func newProgress(w io.Writer, title string) *progress {
	f, ok := w.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) || os.Getenv("TERM") == "dumb" || os.Getenv("CI") != "" {
		return nil
	}
	// The old Windows console prints escape codes as they are.
	if runtime.GOOS == "windows" && os.Getenv("WT_SESSION") == "" {
		return nil
	}
	p := &progress{
		w: w, title: title, colour: paletteFor(os.Getenv), began: time.Now(),
		size: func() (int, int) {
			width, height, err := term.GetSize(int(f.Fd()))
			if err != nil {
				return 80, 24
			}
			return width, height
		},
		quit: make(chan struct{}), done: make(chan struct{}),
	}
	fmt.Fprint(w, "\x1b[?25l") // hide the cursor
	go p.run()
	return p
}

func (p *progress) run() {
	defer close(p.done)
	tick := time.NewTicker(frameTime)
	defer tick.Stop()
	for {
		p.mu.Lock()
		p.draw(p.lines(time.Now()))
		p.frame++
		p.mu.Unlock()
		select {
		case <-p.quit:
			return
		case <-tick.C:
		}
	}
}

// update takes the latest state of the steps.
func (p *progress) update(steps []provider.Step) {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.started == nil {
		p.started, p.took = make([]time.Time, len(steps)), make([]time.Duration, len(steps))
	}
	for i, s := range steps {
		if s.State != provider.Waiting && p.started[i].IsZero() {
			p.started[i] = now
		}
		if s.State == provider.Finished && p.took[i] == 0 {
			p.took[i] = now.Sub(p.started[i])
		}
	}
	p.steps = steps
}

// stop leaves the steps on the screen as they ended, and gives the cursor back.
func (p *progress) stop(ok bool) {
	if p == nil {
		return
	}
	close(p.quit)
	<-p.done
	p.draw(p.summary(ok))
	fmt.Fprint(p.w, "\x1b[?25h")
}

// draw replaces what was drawn before.
func (p *progress) draw(lines []line) {
	width, height := p.size()
	if height > 0 && len(lines) >= height {
		lines = lines[:max(height-1, 0)] // what scrolls away can't be redrawn
	}
	var b strings.Builder
	b.WriteString("\x1b[?2026h") // show it all at once, where that is supported
	if p.drawn > 0 {
		fmt.Fprintf(&b, "\x1b[%dA", p.drawn)
	}
	b.WriteString("\r")
	for _, l := range lines {
		b.WriteString("\x1b[2K" + l.render(width-1) + "\n")
	}
	b.WriteString("\x1b[J\x1b[?2026l")
	p.drawn = len(lines)
	fmt.Fprint(p.w, b.String())
}

// lines is the picture while the reading goes on.
func (p *progress) lines(now time.Time) []line {
	c := p.colour
	spin := spinner[p.frame%len(spinner)]
	// The diamond brightens and dims about every three seconds.
	light := (1 - math.Cos(float64(p.frame)*2*math.Pi/36)) / 2
	out := p.header(c.blend(light*0.6), pulse[p.frame/4%len(pulse)], c.shimmer(p.title, p.frame))
	running := false
	for i, s := range p.steps {
		if s.State != provider.Running {
			out = append(out, p.still(i, "○"))
			continue
		}
		running = true
		if p.at != i {
			p.at, p.shown = i, 0
		}
		l := line{{"  " + spin + " ", c.brand}, {fmt.Sprintf("%-13s", s.Name), c.strong}}
		if s.Total > 0 {
			p.shown += (float64(s.Done)/float64(s.Total) - p.shown) * 0.25
			l = append(l, c.bar(p.shown, p.frame)...)
			l = append(l, span{fmt.Sprintf(" %*d/%d", len(fmt.Sprint(s.Total)), s.Done, s.Total), c.strong})
		}
		if len(s.Reading) > 0 {
			l = append(l, span{"  " + render.Clean(strings.Join(s.Reading, ", ")), c.dim})
		}
		out = append(out, l)
	}
	switch {
	case len(p.steps) == 0:
		out = append(out, line{{"  " + spin + " ", c.brand}, {"Signing in", c.strong}})
	case !running:
		out = append(out, line{{"  " + spin + " ", c.brand}, {"Working out what can reach what", c.strong}})
	}
	return append(out, nil, line{{"  " + seconds(now.Sub(p.began).Truncate(time.Second)) + " · read-only · ctrl+c to stop", c.dim}})
}

// header is the logo with the title beside it, or a small diamond where there
// is no room for that.
func (p *progress) header(diamond, small string, title line) []line {
	const room = 18 // lines for the logo, the steps and what follows
	if width, height := p.size(); width < 50 || height < room {
		return []line{nil, append(line{{"  " + small + " ", p.colour.brand}}, title...), nil}
	}
	out := []line{nil}
	for i, l := range markLines(diamond) {
		l = append(line{{"  ", ""}}, l...)
		switch i {
		case 1:
			l = append(l, span{"   Heawood", p.colour.strong})
		case 2:
			l = append(append(l, span{"   ", ""}), title...)
		}
		out = append(out, l)
	}
	return append(out, nil)
}

// summary is the picture that stays.
func (p *progress) summary(ok bool) []line {
	c := p.colour
	out := p.header(c.brand, "◆", line{{p.title, c.strong}})
	if len(p.steps) == 0 {
		mark, style := "✓", c.good
		if !ok {
			mark, style = "✗", c.bad
		}
		return append(out, line{{"  " + mark + " ", style}, {"Signing in", ""}}, nil)
	}
	for i, s := range p.steps {
		if s.State == provider.Running {
			out = append(out, line{{"  ✗ ", c.bad}, {s.Name, ""}})
			continue
		}
		out = append(out, p.still(i, "–"))
	}
	return append(out, nil)
}

// still is a step that is not running. Waiting is its mark if it has not run.
func (p *progress) still(i int, waiting string) line {
	c, s := p.colour, p.steps[i]
	if s.State != provider.Finished {
		return line{{"  " + waiting + " " + s.Name, c.dim}}
	}
	l := line{{"  ✓ ", c.good}, {fmt.Sprintf("%-13s", s.Name), ""}}
	if s.Unread > 0 {
		l[0] = span{"  ! ", c.warn}
	}
	l = append(l, span{fmt.Sprintf("%6s", seconds(p.took[i])), c.dim}, span{"  " + s.Found, ""})
	if s.Unread > 0 {
		sep := "  "
		if s.Found == "" {
			sep = ""
		}
		l = append(l, span{fmt.Sprintf("%s%d not readable", sep, s.Unread), c.warn})
	}
	return l
}

func seconds(d time.Duration) string {
	if d >= time.Minute {
		return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	if d%time.Second == 0 {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	return fmt.Sprintf("%.1fs", d.Seconds())
}

// span is text in one style, which is what goes in an escape code.
type span struct{ text, style string }

// line is made of characters that are each one column wide.
type line []span

// render writes a line, cut short to fit the width: one that wrapped could not
// be redrawn.
func (l line) render(width int) string {
	total := 0
	for _, s := range l {
		total += len([]rune(s.text))
	}
	left := width
	if total > width {
		left = width - 1 // for the …
	}
	var b strings.Builder
	for _, s := range l {
		text := []rune(s.text)
		if left <= 0 {
			break
		}
		if len(text) > left {
			text = text[:left]
		}
		left -= len(text)
		if s.style == "" {
			b.WriteString(string(text))
		} else {
			b.WriteString("\x1b[" + s.style + "m" + string(text) + "\x1b[0m")
		}
	}
	if total > width && width > 0 {
		b.WriteString("…")
	}
	return b.String()
}

// palette holds the styles a terminal can show. Empty ones are plain.
type palette struct {
	brand, strong, dim, good, warn, bad string
	// blend returns the style of a point between the brand's colour (0) and a
	// lighter one (1).
	blend func(t float64) string
}

func paletteFor(env func(string) string) palette {
	if env("NO_COLOR") != "" {
		return palette{blend: func(float64) string { return "" }}
	}
	p := palette{strong: "1", dim: "2", good: "32", warn: "33", bad: "31"}
	switch depth := env("COLORTERM"); {
	case depth == "truecolor" || depth == "24bit":
		p.blend = func(t float64) string {
			mix := func(from, to float64) int { return int(from + (to-from)*t) }
			return fmt.Sprintf("38;2;%d;%d;%d", mix(0xE5, 0xFF), mix(0x48, 0xD0), mix(0x4D, 0xB8))
		}
	case strings.Contains(env("TERM"), "256color"):
		ramp := []string{"38;5;167", "38;5;203", "38;5;209", "38;5;216", "38;5;223"}
		p.blend = func(t float64) string { return ramp[int(t*float64(len(ramp)-1)+0.5)] }
	default:
		p.blend = func(float64) string { return "31" }
	}
	p.brand = p.blend(0)
	return p
}

// glow is how bright a place is as a band of light goes by, from 0 to 1.
func glow(at, frame, length int) float64 {
	const spread = 5
	centre := frame%(length+4*spread) - spread
	return math.Max(0, 1-math.Abs(float64(at-centre))/spread)
}

// shimmer is text that a band of light moves over.
func (c palette) shimmer(text string, frame int) line {
	runes := []rune(text)
	var out line
	for i, r := range runes {
		style := c.blend(glow(i, frame, len(runes)))
		if style != "" {
			style = "1;" + style
		}
		out = append(out, span{string(r), style})
	}
	return out
}

// bar is a bar that is full to the given part of its width, with a band of light
// moving over that part. It is drawn in half columns.
func (c palette) bar(part float64, frame int) line {
	halves := int(math.Round(min(max(part, 0), 1) * barWidth * 2))
	full := halves / 2
	var out line
	for i := range full {
		out = append(out, span{"━", c.blend(glow(i, frame, barWidth))})
	}
	rest := barWidth - full
	if halves%2 == 1 {
		out = append(out, span{"╸", c.brand})
		rest--
	}
	// Without colour, only the shape can tell the two parts apart.
	empty := "━"
	if c.dim == "" {
		empty = "╌"
	}
	return append(out, span{strings.Repeat(empty, rest), c.dim})
}
