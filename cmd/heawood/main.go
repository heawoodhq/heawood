// Command heawood finds attack paths in cloud accounts. AWS comes first.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the CLI and returns its exit code.
func run(args []string, stdout, stderr io.Writer) int {
	cmd := newRootCmd()
	cmd.SetArgs(args)
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	switch err := cmd.Execute(); {
	case errors.Is(err, errFound):
		return 1
	case err != nil:
		if s := newScreen(stderr); s.isTerminal() {
			fmt.Fprintf(s, "%s%v\n", s.mark("✗", s.Bad), err)
		} else {
			fmt.Fprintf(stderr, "heawood: %v\n", err)
		}
		return 2
	}
	return 0
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "heawood",
		Short:         "Find attack paths in your cloud accounts",
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	root.SetHelpFunc(help)
	root.AddCommand(newVersionCmd(), newSyncCmd(openProvider), newAuditCmd(), newDashboardCmd(), newDiffCmd(), newHookCmd(), newMCPCmd(), newGuardCmd(), newPolicyCmd(), newEvalCmd())
	return root
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if s := newScreen(cmd.OutOrStdout()); s.isTerminal() {
				s.title("version " + version)
				return nil
			}
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "heawood %s\n", version)
			return err
		},
	}
}
