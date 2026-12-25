package agent

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/heawoodhq/heawood/pkg/provider"
	"mvdan.cc/sh/v3/syntax"
)

// command is one program a shell script would run.
type command struct {
	args []string
	// dir is where it runs, as far as cd commands show. Empty if unknown.
	dir string
	// alone reports that nothing runs before it that could write a file it
	// reads: only cd, and no redirection to a file.
	alone bool
}

const maxDepth = 3

// script is a parsed command line.
type script struct {
	commands []command
	// opaque lists what could run something that can't be seen.
	opaque []string
}

// Programs that run the command given as their arguments.
var wrappers = []string{"command", "env", "exec", "nice", "nohup", "stdbuf", "sudo", "time", "timeout"}

var shells = []string{"bash", "sh", "zsh", "dash"}

// Programs whose changes are checked, so that hiding one matters.
var clis = []string{"aws", "terraform", "tofu"}

func mentionsCLI(s string) bool {
	return slices.ContainsFunc(strings.FieldsFunc(s, func(r rune) bool { return !(r >= 'a' && r <= 'z') }), func(w string) bool { return slices.Contains(clis, w) })
}

func parseScript(text, dir string) script {
	p := &parser{dir: dir, alone: true}
	p.parse(text, 0)
	return p.script
}

type parser struct {
	script
	dir   string
	alone bool
}

func (p *parser) parse(text string, depth int) {
	if depth > maxDepth {
		p.opaque = append(p.opaque, "commands nested too deeply")
		return
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(text), "")
	if err != nil {
		if mentionsCLI(text) {
			p.opaque = append(p.opaque, "a command line that could not be read")
		}
		return
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Stmt:
			// The shell opens redirections before it runs the command, so they
			// are looked at first.
			if slices.ContainsFunc(n.Redirs, writes) {
				p.alone = false
			}
		case *syntax.CallExpr:
			words := make([]string, len(n.Args))
			for i, w := range n.Args {
				words[i] = word(w)
			}
			p.call(words, text, depth)
		}
		return true
	})
}

// writes reports whether a redirection puts something in a file.
func writes(r *syntax.Redirect) bool {
	switch r.Op {
	case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.ClbOut, syntax.RdrInOut:
		return word(r.Word) != "/dev/null"
	}
	return false
}

func (p *parser) call(words []string, text string, depth int) {
	words = unwrap(words)
	if len(words) == 0 {
		return
	}
	name := filepath.Base(words[0])
	switch {
	case strings.HasPrefix(words[0], provider.Unknown):
		if mentionsCLI(text) {
			p.opaque = append(p.opaque, "a program whose name is worked out by the shell")
		}
	case name == "cd":
		p.dir = chdir(p.dir, words[1:])
		return // moving about writes nothing
	case name == "eval":
		p.parse(strings.Join(words[1:], " "), depth+1)
		return
	case slices.Contains(shells, name):
		if i := slices.IndexFunc(words, func(w string) bool { return strings.HasPrefix(w, "-") && strings.HasSuffix(w, "c") }); i > 0 && i+1 < len(words) {
			if strings.HasPrefix(words[i+1], provider.Unknown) {
				p.opaque = append(p.opaque, "a script worked out by the shell")
				return
			}
			p.parse(words[i+1], depth+1)
			return
		}
		// A script from a file or standard input.
		if mentionsCLI(text) {
			p.opaque = append(p.opaque, "a script given to "+name)
		}
	case name == "xargs":
		if slices.ContainsFunc(words[1:], func(w string) bool { return slices.Contains(clis, filepath.Base(w)) }) {
			p.opaque = append(p.opaque, "arguments that come from xargs")
		}
	default:
		p.commands = append(p.commands, command{args: words, dir: p.dir, alone: p.alone})
	}
	p.alone = false
}

// unwrap removes programs such as sudo and env from the front of a command.
func unwrap(words []string) []string {
	for len(words) > 1 && slices.Contains(wrappers, filepath.Base(words[0])) {
		words = words[1:]
		// Skip the wrapper's own options, settings and durations.
		for len(words) > 1 && (strings.HasPrefix(words[0], "-") || strings.Contains(words[0], "=") || words[0] != "" && words[0][0] >= '0' && words[0][0] <= '9') {
			words = words[1:]
		}
	}
	return words
}

func chdir(dir string, args []string) string {
	if len(args) != 1 || args[0] == "-" || strings.HasPrefix(args[0], provider.Unknown) || strings.HasPrefix(args[0], "~") || dir == "" {
		return ""
	}
	if filepath.IsAbs(args[0]) {
		return args[0]
	}
	return filepath.Join(dir, args[0])
}

// word returns what a word stands for, or a word starting with
// provider.Unknown if only the shell can tell.
func word(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var b strings.Builder
	known := true
	var add func(parts []syntax.WordPart, quoted bool)
	add = func(parts []syntax.WordPart, quoted bool) {
		for _, part := range parts {
			switch p := part.(type) {
			case *syntax.Lit:
				b.WriteString(unescape(p.Value, quoted))
			case *syntax.SglQuoted:
				if p.Dollar {
					known = false
				}
				b.WriteString(p.Value)
			case *syntax.DblQuoted:
				add(p.Parts, true)
			default:
				known = false
			}
		}
	}
	add(w.Parts, false)
	if !known {
		return provider.Unknown + "…"
	}
	return b.String()
}

// unescape removes the backslashes the shell would remove.
func unescape(s string, quoted bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && (!quoted || strings.IndexByte("\\\"$`\n", s[i+1]) >= 0) {
			i++
			if s[i] == '\n' {
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
