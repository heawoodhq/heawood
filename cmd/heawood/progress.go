package main

import (
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/heawoodhq/heawood/pkg/provider"
	"github.com/heawoodhq/heawood/pkg/render"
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
	size, ok := terminal(w)
	if !ok {
		return nil
	}
	p := &progress{
		w: w, title: title, colour: paletteFor(os.Getenv), began: time.Now(), size: size,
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
	width, height := p.size()
	out := c.header(width, height, c.blend(light*0.6), pulse[p.frame/4%len(pulse)], c.shimmer(p.title, p.frame))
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
		l := line{{"  " + spin + " ", c.Brand}, {fmt.Sprintf("%-13s", s.Name), c.Strong}}
		if s.Total > 0 {
			p.shown += (float64(s.Done)/float64(s.Total) - p.shown) * 0.25
			l = append(l, c.bar(p.shown, p.frame)...)
			l = append(l, span{fmt.Sprintf(" %*d/%d", len(fmt.Sprint(s.Total)), s.Done, s.Total), c.Strong})
		}
		if len(s.Reading) > 0 {
			l = append(l, span{"  " + render.Clean(strings.Join(s.Reading, ", ")), c.Dim})
		}
		out = append(out, l)
	}
	switch {
	case len(p.steps) == 0:
		out = append(out, line{{"  " + spin + " ", c.Brand}, {"Signing in", c.Strong}})
	case !running:
		out = append(out, line{{"  " + spin + " ", c.Brand}, {"Working out what can reach what", c.Strong}})
	}
	return append(out, nil, line{{"  " + seconds(now.Sub(p.began).Truncate(time.Second)) + " · read-only · ctrl+c to stop", c.Dim}})
}

// summary is the picture that stays.
func (p *progress) summary(ok bool) []line {
	c := p.colour
	width, height := p.size()
	out := c.header(width, height, c.Brand, "◆", line{{p.title, c.Strong}})
	if len(p.steps) == 0 {
		mark, style := "✓", c.Good
		if !ok {
			mark, style = "✗", c.Bad
		}
		return append(out, line{{"  " + mark + " ", style}, {"Signing in", ""}}, nil)
	}
	for i, s := range p.steps {
		if s.State == provider.Running {
			out = append(out, line{{"  ✗ ", c.Bad}, {s.Name, ""}})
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
		return line{{"  " + waiting + " " + s.Name, c.Dim}}
	}
	l := line{{"  ✓ ", c.Good}, {fmt.Sprintf("%-13s", s.Name), ""}}
	if s.Unread > 0 {
		l[0] = span{"  ! ", c.Warn}
	}
	l = append(l, span{fmt.Sprintf("%6s", seconds(p.took[i])), c.Dim}, span{"  " + s.Found, ""})
	if s.Unread > 0 {
		sep := "  "
		if s.Found == "" {
			sep = ""
		}
		l = append(l, span{fmt.Sprintf("%s%d not readable", sep, s.Unread), c.Warn})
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
