package main

import (
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/heawoodhq/heawood/pkg/render"
	"github.com/heawoodhq/heawood/pkg/rules"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// This file is what every command looks like in a terminal. What goes to a
// file, a pipe or another program is plain, and has no header.

// terminal reports whether w is a terminal that a person is looking at, and
// returns what gives its size.
func terminal(w io.Writer) (size func() (width, height int), ok bool) {
	f, ok := w.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) || os.Getenv("TERM") == "dumb" || os.Getenv("CI") != "" {
		return nil, false
	}
	// The old Windows console prints escape codes as they are.
	if runtime.GOOS == "windows" && os.Getenv("WT_SESSION") == "" {
		return nil, false
	}
	return func() (int, int) {
		width, height, err := term.GetSize(int(f.Fd()))
		if err != nil {
			return 80, 24
		}
		return width, height
	}, true
}

// screen is where a command writes its result.
type screen struct {
	io.Writer
	palette
	size func() (width, height int) // nil when it is not a terminal
}

func newScreen(w io.Writer) screen {
	size, ok := terminal(w)
	if !ok {
		return screen{Writer: w}
	}
	return screen{w, paletteFor(os.Getenv), size}
}

func (s screen) isTerminal() bool { return s.size != nil }

// title starts a command's output with the logo, in a terminal only.
func (s screen) title(text string) {
	if !s.isTerminal() {
		return
	}
	width, height := s.size()
	for _, l := range s.header(width, height, s.Brand, "◆", line{{text, s.Strong}}) {
		fmt.Fprintln(s, l.render(width-1))
	}
}

// mark returns a sign and a space in a terminal, and nothing elsewhere.
func (s screen) mark(sign, style string) string {
	if !s.isTerminal() {
		return ""
	}
	return render.Paint(style, sign) + " "
}

// working shows a spinner while something takes a while. The function it
// returns ends it and leaves no trace.
func working(w io.Writer, text string) (stop func()) {
	size, ok := terminal(w)
	if !ok {
		return func() {}
	}
	p := &progress{w: w, size: size, colour: paletteFor(os.Getenv)}
	return p.spin(text, 150*time.Millisecond)
}

// spin draws the spinner, but only once the wait is over: most work is done by
// then, and a flash of it would only distract.
func (p *progress) spin(text string, wait time.Duration) (stop func()) {
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-quit:
			return
		case <-time.After(wait):
		}
		tick := time.NewTicker(frameTime)
		defer tick.Stop()
		for {
			p.draw([]line{append(line{{"  " + spinner[p.frame%len(spinner)] + " ", p.colour.Brand}}, p.colour.shimmer(text, p.frame)...)})
			p.frame++
			select {
			case <-quit:
				p.draw(nil)
				return
			case <-tick.C:
			}
		}
	}()
	return func() {
		close(quit)
		<-done
	}
}

var (
	helpHeading = regexp.MustCompile(`(?m)^[A-Z][A-Za-z ]*:$`)
	helpCommand = regexp.MustCompile(`(?m)^  [a-z]+ {2,}`)
)

// help prints a command's help with the logo and colours.
func help(cmd *cobra.Command, _ []string) {
	s := newScreen(cmd.OutOrStdout())
	text, usage := strings.TrimSpace(cmd.Long), cmd.UsageString()
	if s.isTerminal() {
		s.title(cmd.Short)
		usage = helpHeading.ReplaceAllStringFunc(usage, func(h string) string { return render.Paint(s.Strong, h) })
		usage = helpCommand.ReplaceAllStringFunc(usage, func(c string) string { return render.Paint(s.Brand, c) })
	} else if text == "" {
		text = cmd.Short
	}
	if text != "" {
		text += "\n\n"
	}
	fmt.Fprint(s, text+usage)
}

// header is the logo with the title beside it, or a small diamond where there
// is no room for that.
func (c palette) header(width, height int, diamond, small string, title line) []line {
	const room = 18 // lines for the logo, the steps and what follows
	if width < 50 || height < room {
		return []line{nil, append(line{{"  " + small + " ", c.Brand}}, title...), nil}
	}
	out := []line{nil}
	for i, l := range markLines(diamond) {
		l = append(line{{"  ", ""}}, l...)
		switch i {
		case 1:
			l = append(l, span{"   Heawood", c.Strong})
		case 2:
			l = append(append(l, span{"   ", ""}), title...)
		}
		out = append(out, l)
	}
	return append(out, nil)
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
	render.Style
	// blend returns the style of a point between the brand's colour (0) and a
	// lighter one (1).
	blend func(t float64) string
}

func paletteFor(env func(string) string) palette {
	if env("NO_COLOR") != "" {
		return palette{blend: func(float64) string { return "" }}
	}
	p := palette{Style: render.Style{Strong: "1", Dim: "2", Good: "32", Warn: "33", Bad: "31",
		Severities: [...]string{rules.Info: "2", rules.Low: "36", rules.Medium: "33", rules.High: "31", rules.Critical: "1;31"}}}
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
	p.Brand = p.blend(0)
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
		out = append(out, span{"╸", c.Brand})
		rest--
	}
	// Without colour, only the shape can tell the two parts apart.
	empty := "━"
	if c.Dim == "" {
		empty = "╌"
	}
	return append(out, span{strings.Repeat(empty, rest), c.Dim})
}
