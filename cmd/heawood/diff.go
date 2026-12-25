package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/heawoodhq/heawood/pkg/diff"
	"github.com/heawoodhq/heawood/pkg/provider"
	"github.com/heawoodhq/heawood/pkg/render"
	"github.com/heawoodhq/heawood/pkg/rules"
	"github.com/spf13/cobra"
)

// preview works out what a change would add to the saved account.
func preview(s snapshot, change provider.Change) (diff.Result, []string, error) {
	planner, ok := s.analyzer.(provider.Planner)
	if !ok {
		return diff.Result{}, nil, errors.New("previewing changes is not supported for this cloud")
	}
	p, err := planner.Preview(s.meta.Account, s.meta.Snapshot, change)
	if err != nil {
		return diff.Result{}, nil, err
	}
	return diff.Compare(p.Before, p.After), p.Unchecked, nil
}

func newDiffCmd() *cobra.Command {
	var db, plan, failOn string
	var asJSON, asSARIF bool
	cmd := &cobra.Command{
		Use:   "diff --plan tfplan.json | diff -- aws ...",
		Short: "Show what a change would newly expose",
		Long: "Show what a Terraform plan or an AWS command would newly expose.\n" +
			"Nothing is run. Make the plan's JSON with\n" +
			"  terraform plan -out tfplan && terraform show -json tfplan > tfplan.json\n" +
			"It exits with status 1 if the plan adds a finding at or above --fail-on.",
		RunE: func(cmd *cobra.Command, args []string) error {
			threshold, err := severity(failOn)
			if err != nil {
				return err
			}
			change := provider.Change{ReadFile: os.ReadFile}
			if len(args) > 0 {
				change.Commands = [][]string{args}
			}
			switch {
			case (plan == "") == (len(args) == 0):
				return errors.New("give either --plan or a command after --")
			case plan != "":
				if change.TerraformPlan, err = os.ReadFile(plan); err != nil {
					return err
				}
			}
			s, err := loadSnapshot(cmd.Context(), db)
			if err != nil {
				return err
			}
			result, unchecked, err := preview(s, change)
			if err != nil {
				return err
			}
			if asSARIF {
				file := "heawood"
				if plan != "" {
					file = filepath.ToSlash(plan)
				}
				// A finding can't say what was skipped, so say it apart.
				for _, u := range unchecked {
					fmt.Fprintln(cmd.ErrOrStderr(), "not checked:", render.Clean(u))
				}
				if err := render.SARIF(cmd.OutOrStdout(), version, file, result.Findings); err != nil {
					return err
				}
			} else if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				if unchecked == nil {
					unchecked = []string{}
				}
				if err := enc.Encode(struct {
					diff.Result
					Unchecked []string `json:"unchecked"`
				}{result, unchecked}); err != nil {
					return err
				}
			} else {
				printDiff(cmd.OutOrStdout(), result, unchecked)
			}
			if slices.ContainsFunc(result.Findings, func(f rules.Finding) bool { return f.Severity >= threshold }) {
				return errFound
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&plan, "plan", "", "plan as JSON, from terraform show -json")
	cmd.Flags().StringVar(&db, "db", "", "snapshot file (default ~/.heawood/state.db)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	cmd.Flags().BoolVar(&asSARIF, "sarif", false, "print SARIF, for code scanning")
	cmd.MarkFlagsMutuallyExclusive("json", "sarif")
	cmd.Flags().StringVar(&failOn, "fail-on", "critical", "exit with status 1 on a new finding this bad or worse")
	return cmd
}

func printDiff(w io.Writer, result diff.Result, unchecked []string) {
	if result.Empty() {
		fmt.Fprintln(w, "This change opens no new path and adds no finding.")
	}
	if len(result.Paths) > 0 {
		fmt.Fprint(w, "Newly opened paths:\n\n")
		for _, p := range result.Paths {
			render.Path(w, "  ", p)
			fmt.Fprintln(w)
		}
	}
	if len(result.Findings) > 0 {
		render.Findings(w, result.Findings)
		fmt.Fprintln(w, "New:", render.Summary(result.Findings))
	}
	if len(unchecked) > 0 {
		fmt.Fprintf(w, "\nNot checked (%d):\n", len(unchecked))
		for _, u := range unchecked {
			fmt.Fprintf(w, "  %s\n", render.Clean(u))
		}
	}
}
