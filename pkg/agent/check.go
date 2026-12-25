package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/heawoodhq/heawood/pkg/diff"
	"github.com/heawoodhq/heawood/pkg/provider"
	"github.com/heawoodhq/heawood/pkg/render"
	"github.com/heawoodhq/heawood/pkg/rules"
)

// Verdict is what should happen to a command.
type Verdict int

const (
	// Pass leaves the command to the agent's own permissions. It is not an
	// approval.
	Pass Verdict = iota
	// Ask wants a person to decide.
	Ask
	// Deny stops the command.
	Deny
)

func (v Verdict) String() string { return [...]string{"pass", "ask", "deny"}[v] }

// Decision is a verdict and why.
type Decision struct {
	Verdict Verdict
	Reason  string
}

// Snapshot is the saved account that a command is checked against.
type Snapshot struct {
	Account string
	TakenAt time.Time
	Data    []byte
	Planner provider.Planner
}

// Checker decides about command lines.
type Checker struct {
	// Planner says which commands change something.
	Planner provider.Planner
	// Load reads the snapshot. It is only called when a command changes something.
	Load func(ctx context.Context) (Snapshot, error)
	// ShowPlan returns the JSON of a saved Terraform plan.
	ShowPlan func(ctx context.Context, program, dir, file string) ([]byte, error)
	// MaxAge is how old a snapshot may be before a person has to confirm
	// what it says is safe.
	MaxAge time.Duration
	Now    func() time.Time
}

// pending collects the worst verdict and the reasons for it.
type pending struct {
	verdict Verdict
	reasons []string
}

func (p *pending) add(v Verdict, reason string) {
	p.verdict = max(p.verdict, v)
	p.reasons = append(p.reasons, reason)
}

// The most lines of a result that are worth giving back to an agent.
const maxShown = 5

// Check decides about a shell command line run in dir.
func (c Checker) Check(ctx context.Context, line, dir string) Decision {
	s := parseScript(line, dir)
	var out pending
	for _, what := range s.opaque {
		out.add(Ask, "It runs "+what+", so it could not be checked.")
	}

	var changes [][]string
	var files []command // those that read files, which must be trustworthy
	var applies []apply
	for _, cmd := range s.commands {
		if via, ok := c.runThrough(cmd); ok {
			out.add(Ask, "It changes cloud resources through "+render.Clean(via)+", which can change what it does or the account it is for, so it was not checked.")
			continue
		}
		if a, ok := terraformApply(cmd); ok {
			switch {
			case a.other != "":
				out.add(Ask, a.other)
			case a.plan == "":
				out.add(Deny, "An apply without a saved plan can't be checked. Run \""+a.program+" plan -out=tfplan\" on its own, then \""+a.program+" apply tfplan\" on its own.")
			case !cmd.alone:
				out.add(Deny, "Other commands run first and could change the plan. Run \""+a.program+" apply "+a.plan+"\" on its own.")
			case cmd.dir == "":
				out.add(Deny, "The directory the plan is in is not clear. Run the apply from that directory, on its own.")
			default:
				applies = append(applies, a)
			}
			continue
		}
		if c.Planner.Mutates(cmd.args) {
			changes = append(changes, cmd.args)
			files = append(files, cmd)
		}
	}
	if len(changes) == 0 && len(applies) == 0 {
		return out.decision()
	}

	snap, err := c.Load(ctx)
	if err != nil {
		out.add(Ask, "It changes cloud resources and there is no snapshot to check it against: "+err.Error())
		return out.decision()
	}
	checked := func(change provider.Change) {
		p, err := snap.Planner.Preview(snap.Account, snap.Data, change)
		if err != nil {
			out.add(Ask, "It could not be checked: "+err.Error())
			return
		}
		c.judge(&out, diff.Compare(p.Before, p.After), p.Unchecked)
	}
	if len(changes) > 0 {
		checked(provider.Change{Commands: changes, ReadFile: readFile(files)})
	}
	for _, a := range applies {
		plan, err := c.ShowPlan(ctx, a.program, a.dir, a.plan)
		if err != nil {
			out.add(Ask, "The saved plan could not be read: "+err.Error())
			continue
		}
		checked(provider.Change{TerraformPlan: plan})
	}
	if age := c.Now().Sub(snap.TakenAt); c.MaxAge > 0 && age > c.MaxAge && out.verdict < Deny {
		out.add(Ask, fmt.Sprintf("The snapshot is %s old, so it may not show the account as it is now. Run heawood sync.", age.Round(time.Hour)))
	}
	return out.decision()
}

// runThrough returns the program that a command which changes something is run
// by, if it is one that isn't understood.
func (c Checker) runThrough(cmd command) (string, bool) {
	inner := cmd.wrapped()
	if cmd.via != "" {
		inner = append(inner, cmd)
	}
	for _, i := range inner {
		if _, applies := terraformApply(i); applies || c.Planner.Mutates(i.args) {
			return i.via, true
		}
	}
	return "", false
}

// judge turns what a change opens into a verdict.
func (c Checker) judge(out *pending, result diff.Result, unchecked []string) {
	severe := len(result.Paths) > 0
	for _, f := range result.Findings {
		severe = severe || f.Severity >= rules.High
	}
	var b strings.Builder
	for i, p := range result.Paths {
		if i == maxShown {
			fmt.Fprintf(&b, "…and %d more paths.\n", len(result.Paths)-i)
			break
		}
		b.WriteString("It would newly open this path:\n")
		render.Path(&b, render.Plain, "  ", p)
	}
	if len(result.Findings) > 0 {
		// Without this, an agent reads them as true of the account today.
		b.WriteString("It has not run. If it did, these problems would be new:\n")
	}
	for i, f := range result.Findings {
		if i == maxShown {
			fmt.Fprintf(&b, "…and %d more findings.\n", len(result.Findings)-i)
			break
		}
		fmt.Fprintf(&b, "%s %s: %s (%s). Instead: %s\n", strings.ToUpper(f.Severity.String()), f.Rule, f.Title, render.Clean(f.Name), render.Clean(f.Fix.Summary))
	}
	switch {
	case severe:
		out.add(Deny, strings.TrimRight(b.String(), "\n"))
	case len(result.Findings) > 0:
		out.add(Ask, strings.TrimRight(b.String(), "\n"))
	}
	if len(unchecked) > 0 {
		out.add(Ask, "Not checked: "+render.Clean(strings.Join(unchecked[:min(len(unchecked), maxShown)], "; "))+".")
	}
}

func (p pending) decision() Decision {
	return Decision{p.verdict, strings.Join(p.reasons, "\n")}
}

// readFile reads what a command refers to, but only when it can be sure the
// file will be the same when the command runs.
func readFile(commands []command) func(string) ([]byte, error) {
	return func(path string) ([]byte, error) {
		var dir string
		for _, c := range commands {
			for _, a := range c.args {
				if strings.HasSuffix(a, "://"+path) {
					if !c.alone {
						return nil, errors.New("another command runs first and could change " + path)
					}
					dir = c.dir
				}
			}
		}
		if !filepath.IsAbs(path) {
			if dir == "" {
				return nil, errors.New("where " + path + " is can't be told")
			}
			path = filepath.Join(dir, path)
		}
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Size() > 1<<20 {
			return nil, errors.New(path + " is not a small file")
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return io.ReadAll(io.LimitReader(f, 1<<20))
	}
}
