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
	// via is a program that runs it and could change what it does, such as
	// aws-vault. Empty if there is none.
	via string
}

const maxDepth = 3

// script is a parsed command line.
type script struct {
	commands []command
	// opaque lists what could run something that can't be seen.
	opaque []string
}

// Programs that run the command given as their arguments, as it is. Each has
// the options that take their value as the next word: letters, then long names.
var wrappers = map[string][]string{
	"command": {""},
	"env":     {"uCP", "--unset", "--chdir"},
	"exec":    {"a"},
	"nice":    {"n", "--adjustment"},
	"nohup":   {""},
	"stdbuf":  {"ioe", "--input", "--output", "--error"},
	"sudo":    {"ugpCTURDrt", "--user", "--group", "--prompt", "--close-from", "--command-timeout", "--other-user", "--chroot", "--chdir", "--role", "--type"},
	"time":    {"fo", "--format", "--output"},
	"timeout": {"ks", "--kill-after", "--signal"},
}

// Programs whose arguments are text or names, even when they read like a command.
var namers = []string{"echo", "printf", "grep", "egrep", "fgrep", "rg", "git", "gh", "man", "which", "ls", "cat", "cp", "mv", "rm", "mkdir", "touch", "ln", "tar", "diff", "wc", "brew", "apt", "apt-get", "pip"}

// Programs that give their arguments to a shell, here or on another machine.
var remotes = []string{"ssh", "su", "watch"}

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
	via   string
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
	case strings.ContainsAny(words[0], " \t\n") && mentionsCLI(words[0]):
		p.opaque = append(p.opaque, "a command given as one piece of text") // env -S
	case name == "cd":
		p.dir = chdir(p.dir, words[1:])
		return // moving about writes nothing
	case name == "eval":
		p.parse(strings.Join(words[1:], " "), depth+1)
		return
	case slices.Contains(shells, name):
		if i := slices.IndexFunc(words, isScriptOption); i > 0 && i+1 < len(words) {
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
		if slices.ContainsFunc(words[1:], func(w string) bool {
			return slices.Contains(clis, filepath.Base(w)) || slices.Contains(shells, filepath.Base(w)) && mentionsCLI(text)
		}) {
			p.opaque = append(p.opaque, "arguments that come from xargs")
		}
	default:
		p.commands = append(p.commands, command{args: words, dir: p.dir, alone: p.alone, via: p.via})
		p.within(name, words[1:], text, depth)
	}
	p.alone = false
}

// within looks for a script that a program is given to run, such as in
// "aws-vault exec prod -- bash -c ...". Commands given word by word are left to
// wrapped.
func (p *parser) within(name string, args []string, text string, depth int) {
	if slices.Contains(namers, name) || slices.Contains(clis, name) {
		return
	}
	outer, dir := p.via, p.dir
	p.via = name
	defer func() { p.via, p.dir = outer, dir }()
	for i, w := range args {
		if slices.Contains(shells, filepath.Base(w)) && slices.ContainsFunc(args[i+1:], isScriptOption) && mentionsCLI(text) {
			p.call(args[i:], text, depth+1)
			return
		}
		if slices.Contains(remotes, name) && strings.ContainsAny(w, " \t\n") && mentionsCLI(w) {
			p.parse(w, depth+1)
		}
	}
}

// wrapped returns the commands that c might run for another program: every way
// to read the end of its arguments as one.
func (c command) wrapped() []command {
	name := filepath.Base(c.args[0])
	if slices.Contains(namers, name) || slices.Contains(clis, name) {
		return nil
	}
	first := 1
	if name == "find" {
		// The rest are tests, such as -name aws.
		run := slices.IndexFunc(c.args, func(w string) bool { return slices.Contains([]string{"-exec", "-execdir", "-ok", "-okdir"}, w) })
		if run < 0 {
			return nil
		}
		first = run + 1
	}
	var out []command
	for i := first; i < len(c.args); i++ {
		if strings.Contains(c.args[i], "/") && !strings.Contains(c.args[i], "bin/") {
			continue // a file, such as pkg/aws
		}
		out = append(out, command{args: c.args[i:], dir: c.dir, alone: c.alone, via: name})
	}
	return out
}

// isScriptOption reports whether a shell's option says that a script follows.
func isScriptOption(w string) bool {
	return strings.HasPrefix(w, "-") && strings.HasSuffix(w, "c")
}

// unwrap removes programs such as sudo and env from the front of a command.
func unwrap(words []string) []string {
	for len(words) > 1 {
		options, ok := wrappers[filepath.Base(words[0])]
		if !ok {
			break
		}
		words = words[1:]
		// Skip the wrapper's own options, settings and durations.
		for len(words) > 1 {
			w := words[0]
			if takesValue(w, options) && len(words) > 2 {
				words = words[1:]
			} else if !strings.HasPrefix(w, "-") && !strings.Contains(w, "=") && (w == "" || w[0] < '0' || w[0] > '9') {
				break
			}
			words = words[1:]
		}
	}
	return words
}

// takesValue reports whether the value of an option is the next word. Options
// is what a wrapper has: letters, then long names.
func takesValue(word string, options []string) bool {
	if strings.HasPrefix(word, "--") {
		return slices.Contains(options[1:], word)
	}
	if !strings.HasPrefix(word, "-") {
		return false
	}
	// In -nu and -uroot, u takes what is left of the word, or else the next one.
	i := strings.IndexAny(word[1:], options[0])
	return i >= 0 && i == len(word)-2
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
