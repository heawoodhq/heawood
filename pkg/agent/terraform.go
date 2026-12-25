package agent

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/heawoodhq/heawood/pkg/provider"
)

// apply is a command that changes infrastructure through Terraform.
type apply struct {
	program string
	dir     string
	plan    string // the saved plan file, if one is given
	other   string // why it can't be treated as an apply of a plan
}

// Options of apply that take their value as the next word.
var valued = []string{"-var", "-var-file", "-target", "-replace", "-backup", "-state", "-state-out"}

// terraformApply recognises commands that would change infrastructure.
func terraformApply(cmd command) (apply, bool) {
	name := filepath.Base(cmd.args[0])
	if name == "terragrunt" {
		changing := slices.ContainsFunc(cmd.args[1:], func(a string) bool { return a == "apply" || a == "destroy" })
		return apply{program: name, other: "Terragrunt changes can't be checked."}, changing
	}
	if name != "terraform" && name != "tofu" {
		return apply{}, false
	}
	a := apply{program: name, dir: cmd.dir}
	args := cmd.args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if dir, ok := strings.CutPrefix(args[0], "-chdir="); ok {
			switch {
			case strings.HasPrefix(dir, provider.Unknown) || a.dir == "" && !filepath.IsAbs(dir):
				a.dir = ""
			case filepath.IsAbs(dir):
				a.dir = dir
			default:
				a.dir = filepath.Join(a.dir, dir)
			}
		}
		args = args[1:]
	}
	if len(args) == 0 {
		return apply{}, false
	}
	switch {
	case strings.HasPrefix(args[0], provider.Unknown):
		a.other = "The Terraform subcommand is worked out by the shell."
		return a, true
	case args[0] == "destroy":
		a.other = name + " destroy can't be checked: removing a resource can also remove what protected another."
		return a, true
	case args[0] == "import" || args[0] == "state" && len(args) > 1 && slices.Contains([]string{"rm", "mv", "push"}, args[1]):
		a.other = name + " " + args[0] + " changes what Terraform believes exists."
		return a, true
	case args[0] != "apply":
		return apply{}, false
	}
	for i := 1; i < len(args); i++ {
		switch {
		case slices.Contains(valued, args[i]):
			i++
		case args[i] == "-help" || args[i] == "--help":
			return apply{}, false
		case strings.HasPrefix(args[i], "-"):
		case strings.HasPrefix(args[i], provider.Unknown):
			a.other = "The plan file's name is worked out by the shell."
		default:
			a.plan = args[i]
		}
	}
	// The working directory matters only for a relative plan.
	if a.dir == "" && filepath.IsAbs(a.plan) {
		a.dir = filepath.Dir(a.plan)
	}
	return a, true
}
